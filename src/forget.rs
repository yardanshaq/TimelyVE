//! What has to go when a guest is removed for good.
//!
//! Permissions, HA, schedules and firewall rules only name the ID or the name
//! of a guest. The next guest gets the lowest free ID, so what stays behind
//! would apply to it: an earlier user could open it and HA would start it.
//! Not used when a guest moves to another node or is restored over itself.

/// A guest by what other settings call it.
#[derive(Debug, Clone, PartialEq)]
pub enum GuestRef {
    Vm(u32),
    /// Name, and the ID when it is known.
    Ct(String, Option<u32>),
}

impl GuestRef {
    /// `/vms/100`, `/cts/web`, or something below.
    pub fn owns_path(&self, path: &str) -> bool {
        let own = match self {
            GuestRef::Vm(id) => format!("/vms/{id}"),
            GuestRef::Ct(name, _) => format!("/cts/{name}"),
        };
        path.strip_prefix(&own).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    /// `vm:100`, `ct:web` or `ct:101`.
    pub fn has_scope(&self, scope: &str) -> bool {
        match (self, scope.split_once(':')) {
            (GuestRef::Vm(id), Some(("vm", s))) => s == id.to_string(),
            (GuestRef::Ct(name, id), Some(("ct", s))) => s == name || id.is_some_and(|id| s == id.to_string()),
            _ => false,
        }
    }

    /// The guest that this API call removes, if it does.
    pub fn removed_by(method: &str, path: &str) -> Option<Self> {
        let path = path.split('?').next()?.strip_prefix("/api/v1/")?;
        match (method, &path.split('/').collect::<Vec<_>>()[..]) {
            ("DELETE", ["vms", id]) => id.parse().ok().map(GuestRef::Vm),
            ("POST", ["containers", name, "destroy"]) => Some(GuestRef::Ct(name.to_string(), None)),
            _ => None,
        }
    }
}

/// Settings that name the guest.
pub fn leftovers(guest: &GuestRef) -> Vec<&'static str> {
    let note = match guest {
        GuestRef::Vm(id) => format!("vm:{id}"),
        GuestRef::Ct(name, _) => format!("ct:{name}"),
    };
    [
        ("HA", crate::cluster::list_ha_resources().iter().any(|r| match guest {
            GuestRef::Vm(id) => r.resource_type != "ct" && r.vmid == *id,
            GuestRef::Ct(name, id) => r.resource_type == "ct" && (r.ct_name == *name || Some(r.vmid) == *id),
        })),
        ("affinity rules", crate::cluster::list_ha_affinity().iter().any(|r| r.resources.iter().any(|s| guest.has_scope(s)))),
        ("permissions", crate::auth::list_acls().iter().any(|a| guest.owns_path(&a.path))),
        ("pool membership", crate::auth::list_resource_pools().iter().any(|p| match guest {
            GuestRef::Vm(id) => p.vms.contains(id),
            GuestRef::Ct(name, _) => p.cts.contains(name),
        })),
        ("backup schedules", crate::backup::list_schedules().iter().any(|s| s.selection_mode == "include" && match guest {
            GuestRef::Vm(id) => s.target_type == "vm" && s.vmid == Some(*id),
            GuestRef::Ct(name, _) => s.target_type == "ct" && s.ct_name.as_ref() == Some(name),
        })),
        ("firewall rules", crate::firewall::names_guest(guest)),
        ("Timely Cloud", crate::cloud::has_guest(guest)),
        ("notes", crate::system::list_notes().keys().any(|k| k.strip_prefix("timely-notes:").unwrap_or(k) == note)),
    ]
    .into_iter()
    .filter_map(|(what, there)| there.then_some(what))
    .collect()
}

/// The guest is gone already, so a part that fails is reported and the others
/// are done anyway.
pub fn guest(guest: &GuestRef) {
    let note = match guest {
        GuestRef::Vm(id) => format!("vm:{id}"),
        GuestRef::Ct(name, _) => format!("ct:{name}"),
    };
    let done = [
        ("HA", crate::cluster::forget_ha_guest(guest)),
        ("permissions", crate::auth::forget_guest(guest)),
        ("backup schedules", crate::backup::forget_guest(guest)),
        ("firewall rules", crate::firewall::forget_guest(guest)),
        ("Timely Cloud customer", crate::cloud::forget_guest(guest)),
        ("notes", crate::system::forget_note(&note)),
    ];
    for (what, res) in done {
        if let Err(e) = res {
            eprintln!("{note} was removed, but not its {what}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_guest_itself_is_meant() {
        let vm = GuestRef::Vm(10);
        assert!(vm.owns_path("/vms/10") && vm.owns_path("/vms/10/disks"));
        for other in ["/", "/vms", "/vms/100", "/vms/1", "/cts/10", "/storage/10"] {
            assert!(!vm.owns_path(other), "{other}");
        }
        assert!(vm.has_scope("vm:10"));
        assert!(!vm.has_scope("vm:100") && !vm.has_scope("ct:10") && !vm.has_scope("datacenter"));
        let ct = GuestRef::Ct("web".into(), Some(101));
        assert!(ct.owns_path("/cts/web") && !ct.owns_path("/cts/web2"));
        assert!(ct.has_scope("ct:web") && ct.has_scope("ct:101") && !ct.has_scope("vm:101"));
        assert!(!GuestRef::Ct("web".into(), None).has_scope("ct:101"));
    }

    #[test]
    fn removal_on_another_node_is_recognised() {
        let vm = GuestRef::removed_by("DELETE", "/api/v1/vms/105");
        assert_eq!(vm, Some(GuestRef::Vm(105)));
        assert_eq!(GuestRef::removed_by("POST", "/api/v1/containers/web/destroy"), Some(GuestRef::Ct("web".into(), None)));
        for (m, p) in [("DELETE", "/api/v1/vms/105/disks/0"), ("GET", "/api/v1/vms/105"), ("POST", "/api/v1/containers/web/stop")] {
            assert_eq!(GuestRef::removed_by(m, p), None, "{m} {p}");
        }
    }
}
