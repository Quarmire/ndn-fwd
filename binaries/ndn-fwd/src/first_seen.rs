//! Since when this daemon knows each device of the namespaces it holds: the first Data of a key that
//! its validator verified, in `<pib>/suspect/`. A recovery on this device offers by it which of
//! the person's devices to certify again (`ndn-fwd recover`,
//! [`ndn_namespace::root::in_hand`]); no other record tells her device from one that a
//! thief with the lost computer made.

use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use ndn_namespace::PibSuspectStore;
use ndn_security::{Keyring, SuspectMarks, Validator};

/// Keep the record in the PIB at `pib_root` for every namespace `keyring` holds, now or later.
/// Also one this device has no key in: a relay that only follows a namespace may be the one it is
/// recovered on.
pub(crate) fn attach(validator: &Validator, pib_root: &Path, keyring: &Keyring) -> Result<()> {
    let store = Arc::new(PibSuspectStore::new(pib_root));
    let marks = SuspectMarks::open_first_seen(store, SuspectMarks::wall_clock_ms)
        .map_err(|e| anyhow::anyhow!("{}", e.why))?;
    let adopted = Arc::clone(&marks);
    keyring.on_adoption(move |context| watch(&adopted, context.namespace()));
    for context in keyring.contexts() {
        watch(&marks, context.namespace());
    }
    validator
        .attach_suspect_marks(marks)
        .map_err(|_| anyhow::anyhow!("the daemon's validator keeps a record already"))
}

fn watch(marks: &SuspectMarks, namespace: &ndn_packet::Name) {
    if !namespace.is_empty() {
        marks.watch(namespace);
    }
}
