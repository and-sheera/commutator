//! Offline replay of synthetic client replies. Run the ignored test in release mode.
//! Time JSON decoding and model updates separately, without IPC or OS rendering.
use super::*;
use std::time::Instant;

#[test]
#[ignore = "manual timing, compare identical release builds on the same machine"]
fn replay_diagnostics() {
    let empty = traffic_state(false, true, json!([]));
    let mut base = empty.clone();
    base["engine_monitor"] = json!(true);
    let h = Harness::new(base.clone());
    let w = &h.window;
    w.show().unwrap();
    h.resize(slint::LogicalSize::new(1050., 650.));

    fn median(mut values: Vec<f64>) -> f64 {
        values.sort_by(f64::total_cmp);
        values[values.len() / 2]
    }

    let replay = |name: &str, a: Value, b: Value| {
        let wire = [a, b].map(|v| serde_json::to_vec(&v).unwrap());
        let mut decode = Vec::new();
        let mut apply = Vec::new();
        let mut total = Vec::new();
        for i in 0..111 {
            let start = Instant::now();
            let reply: Reply = serde_json::from_slice(&wire[i % 2]).unwrap();
            let parsed = Instant::now();
            let changed = !reply.unchanged_poll();
            let next = h.commands.receive(w, &h.tray, POLL, reply);
            if changed {
                h.present(next);
            }
            let end = Instant::now();
            if i >= 10 {
                decode.push((parsed - start).as_secs_f64() * 1e6);
                apply.push((end - parsed).as_secs_f64() * 1e6);
                total.push((end - start).as_secs_f64() * 1e6);
            }
        }
        println!(
            "{name:20} {:8} bytes  {:8.1} decode  {:8.1} apply  {:8.1} total us",
            wire[0].len(),
            median(decode),
            median(apply),
            median(total)
        );
    };
    let steady = |name: &str, v: Value| replay(name, v.clone(), v);

    w.set_in_background(true);
    steady("tray-unchanged", json!({"seq":42}));
    w.set_in_background(false);
    steady("overview", json!({"state":base}));
    let mut sub = base.clone();
    let servers: Vec<_> = (0..500)
        .map(|i| {
            json!({"name":format!("Сервер {i}"),"protocol":"VLESS",
        "ping":{"key":format!("s{i}:443"),"host":format!("s{i}.example"),"port":443}})
        })
        .collect();
    sub["profiles"][0]["servers"] = json!(servers);
    sub["profiles"][0]["subscription"] = json!(true);
    steady("overview-500", json!({"state":sub}));

    w.set_page(4);
    settle();
    let journal = |count: usize, utc: bool, offset: usize| {
        let lines: Vec<_> = (offset..count + offset)
            .map(|n| {
                format!(
                    "10:{:02}:{:02} UTC DNS до готовности · SERVFAIL={} · групп=2",
                    n / 60,
                    n % 60,
                    n
                )
            })
            .collect();
        let mut log = json!({"summary":"Сеанс", "lines":lines});
        if utc {
            log["utc"] = json!(
                lines
                    .iter()
                    .map(|line| (line, line))
                    .collect::<HashMap<_, _>>()
            );
        }
        json!({"state":base, "log":log})
    };
    steady("journal-200", journal(200, false, 0));
    replay(
        "journal-shift-200",
        journal(200, false, 0),
        journal(200, false, 1),
    );
    steady("journal-utc-1000", journal(1000, true, 0));

    w.set_show_monitor(true);
    settle();
    steady("monitor-off", json!({"state":base}));
    w.set_monitoring(true);
    settle();
    let mut monitor = base.clone();
    monitor["monitor"] = json!({"sample":{"generation":"session","stamp":1000,"down":123456,
        "valid":true,"active":12,"lanes":[{"name":"Работа","active":12,"down":123456}]}});
    steady("monitor-repeat", json!({"state":monitor}));
    let mut samples = Vec::new();
    for stamp in 2..133 {
        monitor["monitor"]["sample"]["stamp"] = json!(2000 * stamp);
        monitor["monitor"]["sample"]["down"] = json!(stamp * 1327);
        let wire = serde_json::to_vec(&json!({"state":monitor})).unwrap();
        let start = Instant::now();
        h.present(
            h.commands
                .receive(w, &h.tray, POLL, serde_json::from_slice(&wire).unwrap()),
        );
        if stamp >= 32 {
            samples.push(start.elapsed().as_secs_f64() * 1e6);
        }
    }
    assert!(w.get_monitor_ready());
    println!("monitor-live {:8.1} total us", median(samples));
    w.set_monitoring(false);
    w.set_show_monitor(false);
    w.set_show_traffic(true);
    settle();
    steady("traffic-off", json!({"state":base}));
    let traffic = |offset: usize| {
        let entries: Vec<_> = (offset..1000 + offset)
            .map(|i| {
                let mut item =
                    traffic_entry(&i.to_string(), i as f64, "Browser", "192.0.2.1", "Работа");
                item["name"] = json!(format!("site-{i}.example"));
                item["name_source"] = json!("dns");
                item
            })
            .collect();
        let mut state = traffic_state(true, true, json!(entries));
        state["engine_monitor"] = json!(true);
        json!({"state":state})
    };
    steady("traffic-1000", traffic(0));
    replay("traffic-shift-1000", traffic(0), traffic(1));
    assert_eq!(w.get_traffic_rows().row_count(), 1000);
    let mut search = Vec::new();
    for n in 0..111 {
        w.set_traffic_query(if n % 2 == 0 { "site-1" } else { "missing" }.into());
        let t = Instant::now();
        w.invoke_traffic_changed();
        settle();
        if n >= 10 {
            search.push(t.elapsed().as_secs_f64() * 1e6);
        }
    }
    println!("traffic-search-1000 {:8.1} total us", median(search));
}
