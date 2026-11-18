// SPDX-License-Identifier: MIT
//! On-demand system-bus service for optional developer setup.
use crate::{
    Caller, Result, bounded,
    developer::Developer,
    dispatch,
    jobs::{self, NewJob},
    monotonic_ms, planner,
    profiles::PROFILES,
    refused,
    system::Host,
};
use enzimos_system_backend::authority::{Authority, Peer};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use zbus::{
    Connection, Proxy,
    message::Header,
    zvariant::{OwnedObjectPath, OwnedValue},
};

pub const NAME: &str = "org.enzimos.Developer1";
pub const PATH: &str = "/org/enzimos/Developer1";
const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";
const IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.enzimos.Developer1")]
pub enum Refusal {
    #[zbus(error)]
    ZBus(zbus::Error),
    Refused(String),
}

fn reply(value: Result<Value>) -> std::result::Result<String, Refusal> {
    value
        .map(|v| v.to_string())
        .map_err(|e| Refusal::Refused(crate::public_code(&e)))
}

/// Root, in the initial mount namespace, with a fixed environment.
#[allow(
    unsafe_code,
    reason = "Single-threaded startup sanitizes the process environment before launching workers."
)]
/// # Safety
/// Call only during single-threaded startup, with no outstanding native
/// environment borrows. This function replaces the process environment.
///
/// # Errors
/// Rejects an invalid caller identity, unsafe runtime context or unavailable account data.
pub unsafe fn guard_root() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("isolated-root-service-required"));
    }
    if fs::read_link("/proc/self/ns/mnt")? != fs::read_link("/proc/1/ns/mnt")? {
        return Err(refused("initial-mount-namespace-required"));
    }
    std::env::set_current_dir("/")?;
    for (key, _) in std::env::vars_os() {
        unsafe { std::env::remove_var(key) };
    }
    unsafe {
        std::env::set_var("PATH", "/usr/bin");
        std::env::set_var("HOME", "/nonexistent");
        std::env::set_var("LANG", "C.UTF-8");
    }
    Ok(())
}

/// The fixed local system bus, never one named by the environment.
pub async fn system_bus() -> Result<Connection> {
    let socket = Path::new(SYSTEM_BUS);
    if fs::canonicalize(socket)? != socket {
        return Err(refused("unsafe-system-bus-path"));
    }
    for parent in socket.ancestors().skip(1) {
        let m = fs::symlink_metadata(parent)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(refused("unsafe-system-bus-parent"));
        }
    }
    let m = fs::symlink_metadata(socket)?;
    if !m.file_type().is_socket() || m.uid() != 0 {
        return Err(refused("unsafe-system-bus-socket"));
    }
    zbus::connection::Builder::address(format!("unix:path={SYSTEM_BUS}").as_str())
        .map_err(|_| refused("unsafe-system-bus-socket"))?
        .build()
        .await
        .map_err(|_| refused("unsafe-system-bus-socket"))
}

/// An ordinary user in an active, unlocked, local graphical session.
pub async fn graphical_peer(authority: &Authority, sender: &str) -> Result<Peer> {
    if !jobs::sender(sender) {
        return Err(refused("unique-system-bus-sender-required"));
    }
    let peer = authority
        .peer(sender)
        .await
        .map_err(|_| refused("not-authorized"))?;
    if !(1000..u32::MAX).contains(&peer.uid) || !["wayland", "x11"].contains(&peer.kind.as_str()) {
        return Err(refused("not-authorized"));
    }
    Ok(peer)
}

/// The job's original caller is still connected, as the same user, in the reviewed session.
pub struct LiveCaller<'a>(pub &'a Authority);

impl Caller for LiveCaller<'_> {
    async fn live(&self, record: &Value) -> Result<()> {
        let sender = record["sender"].as_str().unwrap_or_default();
        let peer = graphical_peer(self.0, sender)
            .await
            .map_err(|_| refused("sender-disconnected"))?;
        if record["uid"] != peer.uid || record["caller_session"] != peer.id.as_str() {
            return Err(refused("sender-context-changed"));
        }
        Ok(())
    }
}

async fn manager(bus: &Connection) -> Result<Proxy<'static>> {
    bounded(
        Proxy::new_owned(
            bus.clone(),
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        ),
        5,
        "worker-unavailable",
    )
    .await
}

struct Activity {
    active: AtomicUsize,
    last: Mutex<Instant>,
}
struct ActiveCall(Arc<Activity>);
impl Drop for ActiveCall {
    fn drop(&mut self) {
        *self.0.last.lock().unwrap() = Instant::now();
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}
fn begin(activity: &Arc<Activity>) -> ActiveCall {
    activity.active.fetch_add(1, Ordering::SeqCst);
    ActiveCall(activity.clone())
}

pub struct Service {
    bus: Connection,
    authority: Arc<Authority>,
    developer: Arc<Developer<Host>>,
    activity: Arc<Activity>,
}

async fn blocking<T: Send + 'static>(
    developer: &Arc<Developer<Host>>,
    work: impl FnOnce(&Developer<Host>) -> Result<T> + Send + 'static,
) -> Result<T> {
    let developer = developer.clone();
    tokio::task::spawn_blocking(move || work(&developer))
        .await
        .map_err(|_| refused("operation-unavailable-or-outcome-unknown"))?
}

impl Service {
    fn sender(header: &Header<'_>) -> Result<String> {
        header
            .sender()
            .map(std::string::ToString::to_string)
            .filter(|s| jobs::sender(s))
            .ok_or_else(|| refused("unique-system-bus-sender-required"))
    }

    async fn do_review(
        &self,
        header: &Header<'_>,
        body: &str,
        operation: &'static str,
    ) -> Result<Value> {
        let sender = Self::sender(header)?;
        let peer = graphical_peer(&self.authority, &sender).await?;
        let request = dispatch::decode(body, &["profiles"])?;
        let profiles = json!(planner::selected_profiles(&request["profiles"])?);
        let uid = peer.uid;
        // Free space is advisory and beside the plan: Start re-derives and
        // compares only the plan review, never this disk block.
        let result = blocking(&self.developer, move |d| {
            let mut review = d.review(&profiles, uid, operation)?;
            review["disk"] = d.disk();
            Ok(review)
        })
        .await?;
        if graphical_peer(&self.authority, &sender).await? != peer {
            return Err(refused("sender-context-changed"));
        }
        Ok(result)
    }

    async fn do_start(
        &self,
        header: &Header<'_>,
        body: &str,
        operation: &'static str,
    ) -> Result<Value> {
        let arrived = Instant::now();
        let arrived_ms = monotonic_ms();
        let sender = Self::sender(header)?;
        let peer = graphical_peer(&self.authority, &sender).await?;
        let request = dispatch::commit(body)?;
        let deadline = arrived + Duration::from_millis(request.valid_for_ms);
        let expired = || {
            if Instant::now() >= deadline {
                Err(refused("request-expired-before-commit"))
            } else {
                Ok(())
            }
        };
        let uid = peer.uid;
        let id = jobs::job_id(uid, &request.request_id);
        if let Some(existing) = self.developer.store.find(&id, Some(uid))? {
            let plan = &existing["review"]["plan"];
            if jobs::operation(&existing) != operation
                || existing["review"]["plan_sha256"] != request.plan_sha256.as_str()
                || plan["profiles"] != json!(request.profiles)
            {
                return Err(refused("request-id-conflict"));
            }
            return jobs::public(&existing);
        }
        expired()?;
        let profiles = json!(request.profiles);
        let fresh = |p: Value| blocking(&self.developer, move |d| d.review(&p, uid, operation));
        let result = fresh(profiles.clone()).await?;
        if result["plan_sha256"] != request.plan_sha256.as_str() {
            return Err(refused("review-stale"));
        }
        expired()?;
        let action = match operation {
            "install" => "org.enzimos.developer.install",
            "remove" => "org.enzimos.developer.remove",
            _ => "org.enzimos.developer.download",
        };
        let grant = self
            .authority
            .authorize(
                &sender,
                action,
                request.allow_interaction,
                arrived,
                request.valid_for_ms,
            )
            .await
            .map_err(|e| {
                if crate::public_code(&e) == e.0 {
                    e
                } else {
                    refused("not-authorized")
                }
            })?;
        if grant.peer != peer || graphical_peer(&self.authority, &sender).await? != peer {
            return Err(refused("sender-context-changed"));
        }
        expired()?;
        if fresh(profiles).await? != result {
            return Err(refused("review-stale"));
        }
        if graphical_peer(&self.authority, &sender).await? != peer {
            return Err(refused("sender-context-changed"));
        }
        expired()?;
        let boot = enzimos_policy::operation::boot_id()?;
        let (record, created) = self.developer.store.create(NewJob {
            request_id: &request.request_id,
            uid,
            sender: &sender,
            boot_id: &boot,
            review: &result,
            caller_session: &peer.id,
            commit_deadline_ms: arrived_ms + request.valid_for_ms,
        })?;
        if created {
            let unit = format!("enzimos-developer-job@{id}.service");
            let started = async {
                bounded(
                    manager(&self.bus)
                        .await?
                        .call::<_, _, OwnedObjectPath>("StartUnit", &(unit.as_str(), "fail")),
                    10,
                    "worker-start-refused",
                )
                .await
            };
            if started.await.is_err() {
                let _ = self.developer.store.transition(
                    &id,
                    &["queued"],
                    "failed",
                    None,
                    Some("worker-start-refused"),
                );
                return Err(refused("worker-start-refused"));
            }
        }
        jobs::public(&record)
    }

    /// Reconcile a job whose worker or boot is gone; never replays it.
    async fn do_status(&self, header: &Header<'_>, body: &str) -> Result<Value> {
        let sender = Self::sender(header)?;
        let uid = graphical_peer(&self.authority, &sender).await?.uid;
        let id = dispatch::job(body)?;
        let store = &self.developer.store;
        let record = store.load(&id, Some(uid))?;
        if jobs::TERMINAL.contains(&jobs::state(&record)) {
            return jobs::public(&record);
        }
        if record["boot_id"].as_str() != Some(enzimos_policy::operation::boot_id()?.as_str()) {
            return jobs::public(&store.settle(&id, "job-from-previous-boot")?);
        }
        let unit = format!("enzimos-developer-job@{id}.service");
        let path: OwnedObjectPath = bounded(
            manager(&self.bus)
                .await?
                .call("LoadUnit", &(unit.as_str(),)),
            5,
            "worker-unavailable",
        )
        .await?;
        let properties = bounded(
            Proxy::new_owned(
                self.bus.clone(),
                "org.freedesktop.systemd1",
                path,
                "org.freedesktop.DBus.Properties",
            ),
            5,
            "worker-unavailable",
        )
        .await?;
        let values: HashMap<String, OwnedValue> = bounded(
            properties.call("GetAll", &("org.freedesktop.systemd1.Unit",)),
            5,
            "worker-unavailable",
        )
        .await?;
        let active = values
            .get("ActiveState")
            .and_then(|v| v.try_clone().ok())
            .and_then(|v| String::try_from(v).ok())
            .unwrap_or_default();
        let job = values
            .get("Job")
            .and_then(|v| v.try_clone().ok())
            .and_then(|v| <(u32, OwnedObjectPath)>::try_from(v).ok())
            .map_or(0, |j| j.0);
        let latest = store.load(&id, Some(uid))?;
        if ["inactive", "failed"].contains(&active.as_str())
            && job == 0
            && !jobs::TERMINAL.contains(&jobs::state(&latest))
        {
            return jobs::public(&store.settle(&id, "worker-ended-without-result")?);
        }
        jobs::public(&latest)
    }

    async fn do_cancel(&self, header: &Header<'_>, body: &str) -> Result<Value> {
        let sender = Self::sender(header)?;
        let uid = graphical_peer(&self.authority, &sender).await?.uid;
        jobs::public(&self.developer.store.cancel(&dispatch::job(body)?, uid)?)
    }
}

pub fn capabilities() -> Value {
    let profiles = PROFILES
        .iter()
        .map(|p| {
            (
                p.name.to_owned(),
                json!({"label": p.label, "packages": p.packages}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    json!({"schema": 1, "bus": NAME, "idle_exit_seconds": IDLE.as_secs(), "profiles": profiles,
        "operations": ["review", "install", "review-download", "download", "review-removal", "remove", "status", "cancel-before-commit"],
        "package_removal": true, "user_data_cleanup": false, "starts_network_services": false, "enables_linger": false})
}

#[zbus::interface(name = "org.enzimos.Developer1")]
impl Service {
    async fn get_capabilities(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Self::sender(&header).map(|_| capabilities()))
    }
    async fn query(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(
            async {
                let uid = graphical_peer(&self.authority, &Self::sender(&header)?)
                    .await?
                    .uid;
                blocking(&self.developer, move |d| d.query(uid)).await
            }
            .await,
        )
    }
    async fn review(
        &self,
        #[zbus(header)] header: Header<'_>,
        body: String,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Service::do_review(self, &header, &body, "install").await)
    }
    async fn start(
        &self,
        #[zbus(header)] header: Header<'_>,
        body: String,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Service::do_start(self, &header, &body, "install").await)
    }
    async fn review_removal(
        &self,
        #[zbus(header)] header: Header<'_>,
        body: String,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Service::do_review(self, &header, &body, "remove").await)
    }
    async fn remove(
        &self,
        #[zbus(header)] header: Header<'_>,
        body: String,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Service::do_start(self, &header, &body, "remove").await)
    }
    async fn review_download(
        &self,
        #[zbus(header)] header: Header<'_>,
        body: String,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Service::do_review(self, &header, &body, "download").await)
    }
    async fn download(
        &self,
        #[zbus(header)] header: Header<'_>,
        body: String,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Service::do_start(self, &header, &body, "download").await)
    }
    async fn status(
        &self,
        #[zbus(header)] header: Header<'_>,
        body: String,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Service::do_status(self, &header, &body).await)
    }
    async fn cancel(
        &self,
        #[zbus(header)] header: Header<'_>,
        body: String,
    ) -> std::result::Result<String, Refusal> {
        let _call = begin(&self.activity);
        reply(Service::do_cancel(self, &header, &body).await)
    }
}

pub async fn serve() -> Result<()> {
    let bus = system_bus().await?;
    let authority = Arc::new(Authority::new(bus.clone()).await?);
    let developer = Arc::new(Developer::installed()?);
    let activity = Arc::new(Activity {
        active: AtomicUsize::new(0),
        last: Mutex::new(Instant::now()),
    });
    let service = Service {
        bus: bus.clone(),
        authority: authority.clone(),
        developer,
        activity: activity.clone(),
    };
    bus.object_server()
        .at(PATH, service)
        .await
        .map_err(|_| refused("service-registration-failed"))?;
    bus.request_name_with_flags(NAME, zbus::fdo::RequestNameFlags::DoNotQueue.into())
        .await
        .map_err(|_| refused("service-name-unavailable"))?;
    loop {
        let idle = (activity.active.load(Ordering::SeqCst) == 0)
            .then(|| activity.last.lock().unwrap().elapsed());
        let wait = match idle {
            Some(idle) if idle >= IDLE => return Ok(()),
            // A restarted logind/polkit is never trusted again; let activation restart us.
            Some(_) if authority.stale() => return Ok(()),
            Some(idle) => IDLE - idle,
            None => IDLE,
        };
        tokio::time::sleep(wait.min(Duration::from_secs(2))).await;
    }
}

/// The worker for one queued job; it binds callers through logind only.
pub async fn work(id: &str) -> Result<Value> {
    if !crate::storage::identifier(id) {
        return Err(refused("job-id"));
    }
    let bus = system_bus().await?;
    let authority = Authority::sessions(bus).await?;
    let developer = Developer::<Host>::installed()?;
    crate::worker::execute(id, &developer, &LiveCaller(&authority)).await
}
