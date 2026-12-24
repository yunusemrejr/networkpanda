//! CSV export of the traffic flow table (GlassWire-style bulk export).
//!
//! Columns follow the Traffic view: who, which protocol and ports, the ML
//! class, volume and first/last seen. Fields are escaped so labels containing
//! commas or quotes survive a round trip through any spreadsheet.

use np_core::model::Snapshot;
use std::path::Path;

fn esc(s: &str) -> String {
    // Spreadsheet formula injection: a field starting with = + - @ or a tab
    // must not be interpreted as a formula by Excel/Sheets. Prefix a tick so
    // the cell renders as literal text.
    let starts_dangerous = s
        .chars()
        .next()
        .map(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
        .unwrap_or(false);
    let s = if starts_dangerous { format!("'{s}") } else { s.to_owned() };
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Write every flow as one CSV row. Returns a human-readable error.
pub fn write_flows_csv(snap: &Snapshot, path: &Path) -> Result<(), String> {
    let mut out = String::new();
    out.push_str(
        "id,device,peer,peer_label,proto,direction,src,dst,class,confidence,packets,bytes,rate_mbps,first_seen,last_seen\n",
    );
    for f in &snap.flows {
        let row = [
            f.id.to_string(),
            esc(&f.device_name),
            f.peer_ip.to_string(),
            esc(&f.peer_label),
            esc(&f.proto),
            esc(&f.direction),
            format!("{}:{}", f.src_ip, f.src_port),
            format!("{}:{}", f.dst_ip, f.dst_port),
            esc(&f.class_label),
            format!("{:.3}", f.confidence),
            f.packets.to_string(),
            f.bytes.to_string(),
            format!("{:.3}", f.rate_mbps),
            format!("{:.3}", f.first_seen),
            format!("{:.3}", f.last_seen),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    std::fs::write(path, out).map_err(|e| format!("could not write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use np_core::model::FlowView;

    fn dummy_snap() -> Snapshot {
        Snapshot {
            flows: vec![FlowView {
            id: 7,
            src_ip: "10.0.0.5".parse().unwrap(),
            dst_ip: "93.184.216.34".parse().unwrap(),
            src_port: 51234,
            dst_port: 443,
            proto: "TCP".to_owned(),
            device_ip: "10.0.0.5".parse().unwrap(),
            device_name: "panda-laptop".to_owned(),
            peer_ip: "93.184.216.34".parse().unwrap(),
            peer_port: 443,
            peer_label: "example, inc".to_owned(),
            class_id: 1,
            class_label: "web".to_owned(),
            confidence: 0.91,
            packets: 12,
            bytes: 4096,
            fwd_packets: 6,
            rev_packets: 6,
            rate_mbps: 0.5,
            first_seen: 1.0,
            last_seen: 2.0,
            direction: "outbound".to_owned(),
            sni_host: None,
            http_host: None,
            dns_name: None,
            tls_version: None,
            tcp_flags: 0,
            scan_like: false,
            own_scan: false,
            ..Default::default()
        }],
            ..Default::default()
        }
    }

    #[test]
    fn csv_escapes_commas_and_round_trips_header() {
        let snap = dummy_snap();
        let dir = std::env::temp_dir().join(format!("np-csv-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("flows.csv");
        write_flows_csv(&snap, &path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("id,device,peer,"));
        assert!(text.contains("\"example, inc\""));
        assert!(text.contains(",web,0.910,"));
        assert!(text.contains("10.0.0.5:51234"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn csv_cr_label_stays_one_record_with_intact_label() {
        let mut snap = dummy_snap();
        snap.flows[0].peer_label = "safe\r=1+1".to_owned();
        let dir = std::env::temp_dir().join(format!("np-csv-cr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("flows.csv");
        write_flows_csv(&snap, &path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut records = 0usize;
        let mut fields: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut in_q = false;
        let bytes: Vec<char> = text.chars().collect();
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            if in_q {
                if c == '"' {
                    if i + 1 < bytes.len() && bytes[i + 1] == '"' {
                        cur.push('"');
                        i += 1;
                    } else {
                        in_q = false;
                    }
                } else {
                    cur.push(c);
                }
            } else if c == '"' {
                in_q = true;
            } else if c == ',' {
                fields.push(std::mem::take(&mut cur));
            } else if c == '\n' {
                fields.push(std::mem::take(&mut cur));
                if !fields.iter().all(|f| f.is_empty()) || records > 0 {
                    records += 1;
                }
                fields.clear();
            } else if c == '\r' {
                // bare CR outside quotes would split records; inside quotes it is data
                fields.push(std::mem::take(&mut cur));
                records += 1;
                fields.clear();
            } else {
                cur.push(c);
            }
            i += 1;
        }
        assert_eq!(records, 2, "header plus one data record; CR must not split");
        assert!(text.contains("\"safe\r=1+1\""), "CR label must be quoted");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn csv_formula_injection_stays_literal_text() {
        let mut snap = dummy_snap();
        snap.flows[0].peer_label = "=1+1&cmd".to_owned();
        snap.flows[0].device_name = "+SUM(A1)".to_owned();
        let dir = std::env::temp_dir().join(format!("np-csv-inj-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("flows.csv");
        write_flows_csv(&snap, &path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "injection must not create extra records");
        let row = lines[1];
        let fields: Vec<&str> = row.split(',').collect();
        assert_eq!(fields.len(), 15, "columns must not shift");
        assert!(row.contains("'=1+1&cmd"), "formula field must be ticked");
        assert!(row.contains("'+SUM(A1)"), "formula device must be ticked");
        assert!(!row.contains(",=1+1&"), "bare formula must not survive as a cell");
        let _ = std::fs::remove_dir_all(dir);
    }
}
