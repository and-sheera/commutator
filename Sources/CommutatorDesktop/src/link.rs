use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::Reply;

const UNEXPECTED_REPLY: &str = "Клиент службы Коммутатора прислал непонятный ответ.";

/// Requests in flight, by the `seq` number the client echoes in its reply. `None` once the client is gone.
type Pending = Arc<Mutex<Option<HashMap<u64, Sender<Reply>>>>>;

/// One line-delimited JSON connection to the Windows client. Replies may arrive in any order, so
/// a dialog or a site check in one request does not hold up the others.
pub struct Link<W> {
    input: W,
    pending: Pending,
}

impl<W: Write> Link<W> {
    pub fn new(input: W, output: impl BufRead + Send + 'static) -> Self {
        let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let replies = pending.clone();
        std::thread::spawn(move || {
            for line in output.lines() {
                let Ok(line) = line else { break };
                // Large replies go straight into the typed snapshot. Only malformed
                // messages need a second pass to identify the waiting request.
                let (id, reply) = match serde_json::from_str::<Reply>(&line) {
                    Ok(reply) => (reply.seq, reply),
                    Err(_) => {
                        #[derive(serde::Deserialize)]
                        struct Envelope {
                            seq: u64,
                        }
                        let Ok(envelope) = serde_json::from_str::<Envelope>(&line) else {
                            continue;
                        };
                        (envelope.seq, Reply::failed(UNEXPECTED_REPLY))
                    }
                };
                let waiting = replies
                    .lock()
                    .unwrap()
                    .as_mut()
                    .and_then(|map| map.remove(&id));
                if let Some(waiting) = waiting {
                    let _ = waiting.send(reply);
                }
            }
            // Dropping the senders wakes every request still waiting for this client.
            replies.lock().unwrap().take();
        });
        Self { input, pending }
    }

    pub fn is_open(&self) -> bool {
        self.pending.lock().unwrap().is_some()
    }

    pub fn send(&mut self, id: u64, mut request: Value) -> Option<Receiver<Reply>> {
        let (sender, receiver) = mpsc::channel();
        self.pending.lock().unwrap().as_mut()?.insert(id, sender);
        request["seq"] = json!(id);
        let written = serde_json::to_writer(&mut self.input, &request)
            .ok()
            .and_then(|()| self.input.write_all(b"\n").ok())
            .and_then(|()| self.input.flush().ok());
        if written.is_none() {
            self.pending
                .lock()
                .unwrap()
                .as_mut()
                .map(|map| map.remove(&id));
            return None;
        }
        Some(receiver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;
    use std::time::Duration;

    #[test]
    fn windows_import_reply_can_include_null_profile_details() {
        let (_client_reads, window_writes) = std::io::pipe().unwrap();
        let (window_reads, mut client_writes) = std::io::pipe().unwrap();
        let mut link = Link::new(window_writes, BufReader::new(window_reads));
        let waiting = link.send(1, json!({"op":"import_path"})).unwrap();

        // The Windows client serializes unset choice fields as null.
        let profile = json!({
            "id": "test-vpn", "name": "Test VPN", "kind": "openvpn",
            "remotes": ["vpn.example:1194 · UDP"], "needs_login": true,
            "servers": null, "error": null, "announce": null,
            "support_url": null, "web_url": null
        });
        let subscription_server = json!({
            "id": "test-server", "name": "Test server", "parent": "test-subscription",
            "kind": null, "remotes": null, "servers": null,
            "error": null, "announce": null, "support_url": null, "web_url": null
        });
        let response = json!({
            "seq": 1,
            "imported": {"id": "test-vpn", "kind": "openvpn"},
            "state": {"profiles": [profile], "choices": [profile, subscription_server]}
        });
        writeln!(client_writes, "{response}").unwrap();

        let reply = waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(reply.error, None);
        assert_eq!(reply.imported.unwrap().id, "test-vpn");
        let state = reply.state.unwrap();
        assert_eq!(state.profiles[0].remotes, ["vpn.example:1194 · UDP"]);
        assert!(state.profiles[0].needs_login);
        assert!(state.profiles[0].servers.is_empty());
        assert_eq!(state.choices[1].parent, "test-subscription");
    }

    #[test]
    fn replies_reach_their_requests_in_any_order() {
        let (client_reads, window_writes) = std::io::pipe().unwrap();
        let (window_reads, mut client_writes) = std::io::pipe().unwrap();
        let mut link = Link::new(window_writes, BufReader::new(window_reads));

        let dialog = link
            .send(1, json!({"op":"import_file","id":"work"}))
            .unwrap();
        let poll = link.send(2, json!({"op":"poll"})).unwrap();
        let mut requests = BufReader::new(client_reads).lines();
        let first: Value = serde_json::from_str(&requests.next().unwrap().unwrap()).unwrap();
        let second: Value = serde_json::from_str(&requests.next().unwrap().unwrap()).unwrap();
        assert_eq!(
            (first["seq"].as_u64(), second["seq"].as_u64()),
            (Some(1), Some(2))
        );
        assert_eq!(
            (first["op"].as_str(), first["id"].as_str()),
            (Some("import_file"), Some("work"))
        );

        // The client answers the poll while the file dialog is still open; a stray line is skipped.
        writeln!(client_writes, r#"{{"error":"stray"}}"#).unwrap();
        writeln!(client_writes, r#"{{"seq":2,"error":"poll"}}"#).unwrap();
        let polled = poll.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(polled.error.as_deref().unwrap_or(""), "poll");
        assert!(
            dialog.try_recv().is_err(),
            "the dialog request is still open"
        );

        writeln!(client_writes, r#"{{"seq":1,"error":"dialog"}}"#).unwrap();
        assert_eq!(
            dialog
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .error
                .as_deref()
                .unwrap_or(""),
            "dialog"
        );
    }

    #[test]
    fn malformed_snapshot_fails_only_the_matching_request() {
        let (_client_reads, input) = std::io::pipe().unwrap();
        let (output, mut client) = std::io::pipe().unwrap();
        let mut link = Link::new(input, BufReader::new(output));
        let first = link.send(1, json!({"op":"poll"})).unwrap();
        let second = link.send(2, json!({"op":"poll"})).unwrap();
        writeln!(client, r#"{{"state":false,"seq":1}}"#).unwrap();
        writeln!(client, r#"{{"seq":2,"state":null}}"#).unwrap();
        let failed = first.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(failed.error.as_deref(), Some(UNEXPECTED_REPLY));
        assert!(
            second
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unchanged_poll()
        );
    }

    #[test]
    fn a_lost_client_wakes_waiting_requests() {
        let (_client_reads, window_writes) = std::io::pipe().unwrap();
        let (window_reads, client_writes) = std::io::pipe().unwrap();
        let mut link = Link::new(window_writes, BufReader::new(window_reads));
        let waiting = link.send(1, json!({"op":"poll"})).unwrap();

        drop(client_writes);
        assert!(waiting.recv_timeout(Duration::from_secs(5)).is_err());
        assert!(!link.is_open());
        assert!(link.send(2, json!({"op":"poll"})).is_none());
    }
}
