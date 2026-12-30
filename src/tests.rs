use std::collections::HashMap;
use std::sync::{Arc, Once};

use keyring_core::{
    CredentialStore, Entry, Error,
    api::{CredentialApi, CredentialPersistence},
    get_default_store,
};

use linux_keyutils::{KeyRing, KeyRingIdentifier};

use super::{Cred, Store};

static SET_STORE: Once = Once::new();

fn usually_goes_in_main() {
    keyring_core::set_default_store(Store::new().unwrap());
}

#[test]
fn test_store_methods() {
    SET_STORE.call_once(usually_goes_in_main);
    let store = get_default_store().unwrap();
    let vendor1 = store.vendor();
    let id1 = store.id();
    let vendor2 = store.vendor();
    let id2 = store.id();
    assert_eq!(vendor1, vendor2);
    assert_eq!(id1, id2);
    let store2: Arc<CredentialStore> = Store::new().unwrap();
    let vendor3 = store2.vendor();
    let id3 = store2.id();
    assert_eq!(vendor1, vendor3);
    assert_ne!(id1, id3);
}

fn entry_new(service: &str, user: &str) -> Entry {
    SET_STORE.call_once(usually_goes_in_main);
    Entry::new(service, user).unwrap_or_else(|err| {
        panic!("Couldn't create entry (service: {service}, user: {user}): {err:?}")
    })
}

fn generate_random_string() -> String {
    use fastrand;
    use std::iter::repeat_with;
    repeat_with(fastrand::alphanumeric).take(12).collect()
}

fn generate_random_bytes() -> Vec<u8> {
    use fastrand;
    use std::iter::repeat_with;
    repeat_with(|| fastrand::u8(..)).take(24).collect()
}

// A round-trip password test that doesn't delete the credential afterward
fn test_round_trip_no_delete(case: &str, entry: &Entry, in_pass: &str) {
    entry
        .set_password(in_pass)
        .unwrap_or_else(|err| panic!("Can't set password for {case}: {err:?}"));
    let out_pass = entry
        .get_password()
        .unwrap_or_else(|err| panic!("Can't get password: {case}: {err:?}"));
    assert_eq!(
        in_pass, out_pass,
        "Passwords don't match for {case}: set='{in_pass}', get='{out_pass}'",
    )
}

// A round-trip password test that does delete the credential afterward
fn test_round_trip(case: &str, entry: &Entry, in_pass: &str) {
    test_round_trip_no_delete(case, entry, in_pass);
    entry
        .delete_credential()
        .unwrap_or_else(|err| panic!("Can't delete password: {case}: {err:?}"));
    let password = entry.get_password();
    assert!(
        matches!(password, Err(Error::NoEntry)),
        "Got a deleted password: {case}",
    );
}

// A round-trip secret test that does delete the credential afterward
fn test_round_trip_secret(case: &str, entry: &Entry, in_secret: &[u8]) {
    entry
        .set_secret(in_secret)
        .unwrap_or_else(|err| panic!("Can't set secret for {case}: {err:?}"));
    let out_secret = entry
        .get_secret()
        .unwrap_or_else(|err| panic!("Can't get secret for {case}: {err:?}"));
    assert_eq!(
        in_secret, &out_secret,
        "Secrets don't match for {case}: set='{in_secret:?}', get='{out_secret:?}'",
    );
    entry
        .delete_credential()
        .unwrap_or_else(|err| panic!("Can't delete credential for {case}: {err:?}"));
    let secret = entry.get_secret();
    assert!(
        matches!(secret, Err(Error::NoEntry)),
        "Got a deleted password: {case}",
    );
}

#[test]
fn test_invalid_parameter() {
    SET_STORE.call_once(usually_goes_in_main);
    let modifiers = HashMap::from([("description", "")]);
    let entry = Entry::new_with_modifiers("service", "user", &modifiers);
    assert!(matches!(entry, Err(Error::Invalid(_, _))));
    let store: Arc<CredentialStore> =
        Store::new_with_configuration(&HashMap::from([("service_no_divider", "true")])).unwrap();
    let entry = store.build("ser@vice", "user", None);
    assert!(matches!(entry, Err(Error::Invalid(_, _))));
    let store: Arc<CredentialStore> = Store::new_with_configuration(&HashMap::from([
        ("service_no_divider", "true"),
        ("divider", ""),
    ]))
    .unwrap();
    let entry = store.build("service", "user", None);
    assert!(matches!(entry, Err(Error::Invalid(_, _))));
}

#[test]
fn test_missing_entry() {
    let name = generate_random_string();
    let entry = entry_new(&name, &name);
    assert!(matches!(entry.get_password(), Err(Error::NoEntry)))
}

#[test]
fn test_empty_password() {
    let name = generate_random_string();
    let in_pass = "";
    let entry = entry_new(&name, &name);
    assert!(matches!(
        entry.set_password(in_pass),
        Err(Error::Invalid(_, _))
    ));
    _ = entry.delete_credential();
}

#[test]
fn test_round_trip_ascii_password() {
    let name = generate_random_string();
    let entry = entry_new(&name, &name);
    test_round_trip("ascii password", &entry, "test ascii password");
}

#[test]
fn test_round_trip_non_ascii_password() {
    let name = generate_random_string();
    let entry = entry_new(&name, &name);
    test_round_trip("non-ascii password", &entry, "このきれいな花は桜です");
}

#[test]
fn test_entries_with_same_and_different_specifiers() {
    let name1 = generate_random_string();
    let name2 = generate_random_string();
    let entry1 = entry_new(&name1, &name2);
    let entry2 = entry_new(&name1, &name2);
    let entry3 = entry_new(&name2, &name1);
    entry1.set_password("test password").unwrap();
    let pw2 = entry2.get_password().unwrap();
    assert_eq!(pw2, "test password");
    _ = entry3.get_password().unwrap_err();
    entry1.delete_credential().unwrap();
    _ = entry2.get_password().unwrap_err();
    entry3.delete_credential().unwrap_err();
}

#[test]
fn test_round_trip_random_secret() {
    let name = generate_random_string();
    let entry = entry_new(&name, &name);
    let secret = generate_random_bytes();
    test_round_trip_secret("non-ascii password", &entry, secret.as_slice());
}

#[test]
fn test_update() {
    let name = generate_random_string();
    let entry = entry_new(&name, &name);
    test_round_trip_no_delete("initial ascii password", &entry, "test ascii password");
    test_round_trip(
        "updated non-ascii password",
        &entry,
        "このきれいな花は桜です",
    );
}

#[test]
fn test_get_credential_and_specifiers() {
    let name1 = generate_random_string();
    let name2 = generate_random_string();
    let entry1 = entry_new(&name1, &name2);
    assert!(matches!(entry1.get_credential(), Err(Error::NoEntry)));
    entry1.set_password("password for entry1").unwrap();
    let cred1 = entry1.as_any().downcast_ref::<Cred>().unwrap();
    let wrapper = entry1.get_credential().unwrap();
    let cred2 = wrapper.as_any().downcast_ref::<Cred>().unwrap();
    assert_eq!(cred1 as *const _, cred2 as *const _);
    let (service, user) = wrapper.get_specifiers().unwrap();
    assert_eq!(service, name1);
    assert_eq!(user, name2);
    entry1.delete_credential().unwrap();
    wrapper.delete_credential().unwrap_err();
    let modifiers = HashMap::from([("description", name1.as_str())]);
    let entry2 = Entry::new_with_modifiers(&name1, &name1, &modifiers).unwrap();
    assert!(entry2.get_specifiers().is_none());
    entry2.delete_credential().unwrap_err();
}

#[test]
fn test_create_then_move() {
    let name = generate_random_string();
    let entry = entry_new(&name, &name);
    let test = move || {
        let password = "test ascii password";
        entry.set_password(password).unwrap();
        let stored_password = entry.get_password().unwrap();
        assert_eq!(stored_password, password);
        let password = "このきれいな花は桜です";
        entry.set_password(password).unwrap();
        let stored_password = entry.get_password().unwrap();
        assert_eq!(stored_password, password);
        entry.delete_credential().unwrap();
        assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
    };
    let handle = std::thread::spawn(test);
    assert!(handle.join().is_ok(), "Couldn't execute on thread")
}

#[test]
fn test_simultaneous_create_then_move() {
    let mut handles = vec![];
    for i in 0..10 {
        let name = format!("{}-{}", generate_random_string(), i);
        let entry = entry_new(&name, &name);
        let test = move || {
            entry.set_password(&name).unwrap();
            let stored_password = entry.get_password().unwrap();
            assert_eq!(stored_password, name);
            entry.delete_credential().unwrap();
            assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
        };
        handles.push(std::thread::spawn(test))
    }
    for handle in handles {
        handle.join().unwrap()
    }
}

#[test]
fn test_create_set_then_move() {
    let name = generate_random_string();
    let entry = entry_new(&name, &name);
    let password = "test ascii password";
    entry.set_password(password).unwrap();
    let test = move || {
        let stored_password = entry.get_password().unwrap();
        assert_eq!(stored_password, password);
        entry.delete_credential().unwrap();
        assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
    };
    let handle = std::thread::spawn(test);
    assert!(handle.join().is_ok(), "Couldn't execute on thread")
}

#[test]
fn test_simultaneous_create_set_then_move() {
    let mut handles = vec![];
    for i in 0..10 {
        let name = format!("{}-{}", generate_random_string(), i);
        let entry = entry_new(&name, &name);
        entry.set_password(&name).unwrap();
        let test = move || {
            let stored_password = entry.get_password().unwrap();
            assert_eq!(stored_password, name);
            entry.delete_credential().unwrap();
            assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
        };
        handles.push(std::thread::spawn(test))
    }
    for handle in handles {
        handle.join().unwrap()
    }
}

#[test]
fn test_simultaneous_independent_create_set() {
    let mut handles = vec![];
    for i in 0..10 {
        let name = format!("thread_entry{i}");
        let test = move || {
            let entry = entry_new(&name, &name);
            entry.set_password(&name).unwrap();
            let stored_password = entry.get_password().unwrap();
            assert_eq!(stored_password, name);
            entry.delete_credential().unwrap();
            assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
        };
        handles.push(std::thread::spawn(test))
    }
    for handle in handles {
        handle.join().unwrap()
    }
}

#[test]
fn test_multiple_create_delete_single_thread() {
    let name = generate_random_string();
    let entry = entry_new(&name, &name);
    let repeats = 10;
    for _i in 0..repeats {
        entry.set_password(&name).unwrap();
        let stored_password = entry.get_password().unwrap();
        assert_eq!(stored_password, name);
        entry.delete_credential().unwrap();
        assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
    }
}

#[test]
fn test_simultaneous_multiple_create_delete_single_thread() {
    let mut handles = vec![];
    for t in 0..10 {
        let name = generate_random_string();
        let test = move || {
            let name = format!("{name}-{t}");
            let entry = entry_new(&name, &name);
            let repeats = 10;
            for _i in 0..repeats {
                entry.set_password(&name).unwrap();
                let stored_password = entry.get_password().unwrap();
                assert_eq!(stored_password, name);
                entry.delete_credential().unwrap();
                assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
            }
        };
        handles.push(std::thread::spawn(test))
    }
    for handle in handles {
        handle.join().unwrap()
    }
}

#[test]
fn test_persistence() {
    let store: Arc<CredentialStore> = Store::new().unwrap();
    assert!(matches!(
        store.persistence(),
        CredentialPersistence::UntilReboot
    ));
}

/// Run a function on its own thread, in the given session.
///
/// Session keyrings belong to a thread, so this simulates a separate login
/// without affecting the other tests. With no name, the session is new and
/// empty: unlike most logins, it doesn't include the user keyring.
fn in_session<T: Send + 'static>(
    name: Option<String>,
    test: impl FnOnce() -> T + Send + 'static,
) -> T {
    let run = move || {
        // Replace the session keyring of the current thread. Joins the session
        // keyring with the given name, or a new anonymous one.
        const KEYCTL_JOIN_SESSION_KEYRING: libc::c_int = 1;
        let name = name.map(|n| std::ffi::CString::new(n).unwrap());
        let ptr = name.as_ref().map_or(std::ptr::null(), |n| n.as_ptr());
        let res = unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, ptr) };
        assert!(res > 0, "{}", std::io::Error::last_os_error());

        // Run the provided test function
        test()
    };
    std::thread::spawn(run).join().unwrap()
}

/// Entries must work in a process that has no session keyring, which can be the
/// case in containers, cron jobs and some services.
///
/// The kernel falls back to the user-session keyring there, so the test joins it
/// explicitly. Linking the persistent keyring to that session made the kernel
/// replace it with a new one. That left the entry with a keyring it could no
/// longer use, and setting a password failed with `AccessDenied`.
#[test]
fn test_user_session_fallback() {
    // The user-session keyring is named after the UID
    let uid = unsafe { libc::getuid() };
    in_session(Some(format!("_uid_ses.{uid}")), || {
        let session = KeyRing::from_special_id(KeyRingIdentifier::Session, false).unwrap();
        let fallback = KeyRing::from_special_id(KeyRingIdentifier::UserSession, false).unwrap();
        // Make sure that we're really testing the fallback
        assert_eq!(session, fallback);

        let name = generate_random_string();
        let entry = entry_new(&name, &name);
        test_round_trip("user-session fallback", &entry, "test password");

        // Creating an entry must not replace the session
        let after = KeyRing::from_special_id(KeyRingIdentifier::Session, false).unwrap();
        assert_eq!(session, after);
    });
}

/// An update made in one session must be visible in the user's other sessions.
///
/// When keys were stored in the session keyring, the second session created its
/// own key instead of updating the first one. The first session then kept
/// returning the old password.
#[test]
fn test_update_from_other_session() {
    let name = generate_random_string();
    let name2 = name.clone();
    in_session(None, move || {
        let entry = entry_new(&name, &name);
        entry.set_password("first").unwrap();
        // Update it without reading it first. Reading used to link the existing
        // key into the second session, which hid the problem.
        in_session(None, move || {
            entry_new(&name2, &name2).set_password("second").unwrap();
        });
        assert_eq!(entry.get_password().unwrap(), "second");
        entry.delete_credential().unwrap();
    });
}

/// An entry must still work after the thread and session that created it are gone.
///
/// When keys were stored in the session keyring, the entry depended on the
/// keyring of the session it was created in, which other sessions can't access
/// and which is destroyed when its last thread exits.
#[test]
fn test_entry_used_from_other_session() {
    let name = generate_random_string();
    let entry = in_session(None, move || {
        let entry = entry_new(&name, &name);
        entry.set_password("test password").unwrap();
        entry
    });
    // The entry must not depend on the session it was created in, whether or
    // not the kernel has destroyed that session's keyring yet
    in_session(None, move || {
        // This session doesn't include the user keyring, which is linked to it
        // when any entry is created. Most logins already include it.
        entry_new("other", "entry");
        assert_eq!(entry.get_password().unwrap(), "test password");
        entry.delete_credential().unwrap();
    });
}

/// Passwords stored by version 1.0 or earlier must still be found after upgrading.
///
/// Those versions stored keys in the session keyring and linked them to the
/// persistent keyring, so after logging out they're only in the persistent one.
#[test]
fn test_key_only_in_persistent_keyring() {
    let name = generate_random_string();
    let description = entry_new(&name, &name)
        .as_any()
        .downcast_ref::<Cred>()
        .unwrap()
        .description
        .clone();
    // Store a key the way that version 1.0 did, in a session that then ends
    in_session(None, move || {
        let persistent = KeyRing::get_persistent(KeyRingIdentifier::Session).unwrap();
        let session = KeyRing::from_special_id(KeyRingIdentifier::Session, false).unwrap();
        let key = session.add_key(&description, "old password").unwrap();
        persistent.link_key(key).unwrap();
    });
    // It can be read and deleted from outside of that session
    let entry = entry_new(&name, &name);
    assert_eq!(entry.get_password().unwrap(), "old password");
    entry.delete_credential().unwrap();
    assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
}

/// Deleting must succeed when there is no persistent keyring, because the kernel
/// doesn't support it or because it expired.
///
/// The key is then only linked to one keyring, so unlinking it is enough to
/// delete it, and invalidating it afterwards fails. That isn't an error.
#[test]
fn test_delete_without_persistent_keyring() {
    let test = || {
        // Use the thread keyring in place of the user keyring, which has the
        // persistent keyring linked to it
        let cred = Cred {
            session: KeyRing::from_special_id(KeyRingIdentifier::Thread, true).unwrap(),
            persistent: None,
            description: generate_random_string(),
            specifiers: None,
        };
        cred.set_secret(b"test secret").unwrap();
        assert_eq!(cred.get_secret().unwrap(), b"test secret");
        cred.delete_credential().unwrap();
        assert!(matches!(cred.get_secret(), Err(Error::NoEntry)));
    };
    std::thread::spawn(test).join().unwrap();
}
