//! The UI wakes on replies and local changes. Only service status needs a periodic read.
use super::*;

impl Reply {
    pub(super) fn unchanged_poll(&self) -> bool {
        self.seq != 0 && self.state.is_none() && self.error.is_none() && !self.unavailable
    }
}

pub(super) struct Polls {
    timer: Timer,
    lane: Sender<(u64, Value)>,
    commands: Commands,
    background: Cell<bool>,
    refresh: Cell<bool>,
}

impl Polls {
    fn schedule(&self, w: &DesktopWindow) {
        let background = w.get_in_background() || !w.window().is_visible();
        let live = w.get_monitor_active()
            || if w.get_show_traffic() {
                w.get_watching_traffic() && w.get_running()
            } else {
                !w.get_monitor_open()
            };
        let seconds = if !background && diagnostics_visible(w) && live {
            1
        } else if background
            && w.get_online()
            && !w.get_running()
            && w.get_icon_state() == TrayState::Off
            && !w.get_busy()
            && !w.get_checking()
        {
            6
        } else {
            3
        };
        let interval = Duration::from_secs(seconds);
        if self.timer.interval() != interval {
            self.timer.set_interval(interval);
        }
        if self.background.replace(background) && !background {
            // A compact reply that is already on its way cannot refresh the reopened page.
            self.refresh.set(true);
        }
    }

    fn request(&self, w: &DesktopWindow) {
        if w.get_polling() || w.get_requesting_snapshot() {
            return;
        }
        if self
            .lane
            .send((POLL, self.commands.poll_request(w)))
            .is_ok()
        {
            self.commands.poll_sent();
            w.set_polling(true);
            self.refresh.set(false);
        }
    }

    pub(super) fn after_reply(&self, w: &DesktopWindow) {
        self.schedule(w);
        if self.refresh.get() {
            self.request(w);
        }
    }
}

pub(super) fn bind(w: &DesktopWindow, lane: Sender<(u64, Value)>, commands: Commands) -> Rc<Polls> {
    let polls = Rc::new(Polls {
        timer: Timer::default(),
        lane,
        commands,
        background: Cell::new(false),
        refresh: Cell::new(false),
    });
    let (weak, timer) = (w.as_weak(), Rc::downgrade(&polls));
    polls
        .timer
        .start(TimerMode::Repeated, Duration::from_secs(3), move || {
            if let (Some(w), Some(polls)) = (weak.upgrade(), timer.upgrade()) {
                polls.schedule(&w);
                polls.request(&w);
            }
        });
    let (weak, schedule) = (w.as_weak(), polls.clone());
    w.on_schedule_changed(move || {
        if let Some(w) = weak.upgrade() {
            schedule.after_reply(&w);
        }
    });
    // Several properties may change in a single action. Publish only the settled state.
    let weak = w.as_weak();
    let queued = Rc::new(Cell::new(false));
    w.on_desktop_changed(move || {
        if !queued.replace(true) {
            let (weak, queued) = (weak.clone(), queued.clone());
            Timer::single_shot(Duration::ZERO, move || {
                queued.set(false);
                if let Some(w) = weak.upgrade() {
                    w.invoke_sync_desktop();
                }
            });
        }
    });
    polls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_polling_follows_visibility_and_refreshes_after_a_late_tray_reply() {
        i_slint_backend_testing::init_no_event_loop();
        let w = DesktopWindow::new().unwrap();
        let (send, receive) = mpsc::channel();
        let commands = Commands::new(send.clone(), Shell::new(&w, false));
        commands.snapshot_seq.set(7);
        let polls = bind(&w, send, commands);
        w.show().unwrap();
        w.set_online(true);
        w.set_engine_monitor(true);
        w.set_icon_state(TrayState::Off);
        w.set_page(4);
        let settle = slint::platform::update_timers_and_animations;
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(1));
        w.set_show_monitor(true);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(3));
        w.set_running(true);
        w.set_monitoring(true);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(1));
        w.set_show_monitor(false);
        w.set_show_traffic(true);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(1));
        w.set_monitoring(false);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(3));
        w.set_watching_traffic(true);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(1));
        w.set_watching_traffic(false);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(3));
        w.set_show_traffic(false);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(1));
        w.set_running(false);
        settle();
        w.set_in_background(true);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(6));
        assert!(!diagnostics_visible(&w));
        i_slint_backend_testing::mock_elapsed_time(Duration::from_secs(3));
        settle();
        assert!(receive.try_recv().is_err());
        i_slint_backend_testing::mock_elapsed_time(Duration::from_secs(3));
        settle();
        assert_eq!(
            receive.try_recv().unwrap().1,
            json!({"op":"poll","tray_since":7})
        );
        w.set_in_background(false);
        settle();
        assert!(receive.try_recv().is_err());
        w.set_polling(false);
        polls.after_reply(&w);
        assert_eq!(receive.try_recv().unwrap().1["view_log"], true);
        w.set_running(true);
        w.set_in_background(true);
        settle();
        assert_eq!(polls.timer.interval(), Duration::from_secs(3));
        w.set_polling(false);
        w.set_requesting_snapshot(true);
        i_slint_backend_testing::mock_elapsed_time(Duration::from_secs(3));
        settle();
        assert!(receive.try_recv().is_err());
    }

    #[test]
    fn idle_tray_has_no_periodic_sync_and_coalesces_local_changes() {
        i_slint_backend_testing::init_no_event_loop();
        let w = DesktopWindow::new().unwrap();
        let (send, _recv) = mpsc::channel();
        let commands = Commands::new(send.clone(), Shell::new(&w, false));
        let _polls = bind(&w, send, commands);
        let count = Rc::new(Cell::new(0));
        let calls = count.clone();
        w.on_sync_desktop(move || calls.set(calls.get() + 1));
        w.show().unwrap();
        w.set_online(true);
        let settle = || {
            slint::platform::update_timers_and_animations();
            slint::platform::update_timers_and_animations();
        };
        settle();
        count.set(0);
        for _ in 0..20 {
            i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(100));
            settle();
        }
        assert_eq!(count.get(), 0);
        w.set_dirty(true);
        w.set_sheet(Sheet::About);
        w.set_requesting_check(true);
        settle();
        assert_eq!(count.get(), 1);
    }
}
