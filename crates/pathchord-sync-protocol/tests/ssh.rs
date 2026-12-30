use pathchord_sync_protocol::ssh::{Error, KeyType, Protection, PublicKey, Purpose, Signer};
use serde_json::json;
use std::process::Command;

#[test]
fn generates_and_imports_management_keys_and_separates_signature_purposes() {
    assert_eq!(KeyType::default(), KeyType::Ed25519);
    assert_eq!(Protection::default(), Protection::Prompt);
    for kind in [
        KeyType::Ed25519,
        KeyType::Ecdsa256,
        KeyType::Ecdsa384,
        KeyType::Ecdsa521,
        KeyType::Rsa(3072),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("management");
        let generated = Signer::generate(&path, kind, Protection::Unencrypted).unwrap();
        assert_eq!(generated.public_key().key_type(), kind);
        let imported = Signer::import(&path).unwrap();
        let public = imported.public_key();
        assert_eq!(public, generated.public_key());
        assert_eq!(
            &PublicKey::parse(&format!("{} local comment", public.as_str())).unwrap(),
            public
        );
        assert!(PublicKey::parse(&format!("{}\n{}", public.as_str(), public.as_str())).is_err());
        let message = json!({"source":"example","list":[1,2]});
        let envelope = imported.sign(Purpose::Commit, &message).unwrap();
        public.verify(Purpose::Commit, &message, &envelope).unwrap();
        if kind == KeyType::Rsa(3072) {
            assert!(matches!(
                envelope["algorithm"].as_str(),
                Some("rsa-sha2-256" | "rsa-sha2-512")
            ));
        }
        assert!(
            public
                .verify(Purpose::Checkpoint, &message, &envelope)
                .is_err()
        );
        assert!(
            public
                .verify(
                    Purpose::Commit,
                    &json!({"source":"example","list":[2,1]}),
                    &envelope
                )
                .is_err()
        );
        for (name, value) in [
            ("purpose", "checkpoint"),
            ("hash", "sha1"),
            ("algorithm", "ssh-rsa"),
            ("algorithm", "ssh-dss"),
            ("keyId", "other"),
        ] {
            let mut changed = envelope.clone();
            changed[name] = json!(value);
            assert!(public.verify(Purpose::Commit, &message, &changed).is_err());
        }
    }
}

#[test]
fn enforces_distinct_rsa_floors_and_never_overwrites_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    for kind in [KeyType::Rsa(1024), KeyType::Rsa(2048)] {
        assert!(matches!(
            Signer::generate(&path, kind, Protection::Unencrypted),
            Err(Error::Key)
        ));
        assert!(!path.exists());
    }
    for bits in [1024, 2048] {
        let id = dir.path().join(bits.to_string());
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "rsa", "-b", &bits.to_string(), "-N", "", "-f"])
                .arg(&id)
                .status()
                .unwrap()
                .success()
        );
        let imported = Signer::import(&id);
        if bits == 1024 {
            assert!(matches!(imported, Err(Error::Key)));
            continue;
        }
        let imported = imported.unwrap();
        imported
            .sign(Purpose::Checkpoint, &json!({"revision":1}))
            .unwrap();
        assert!(Signer::generate(&id, KeyType::Ed25519, Protection::Unencrypted).is_err());
        assert_eq!(
            Signer::import(&id).unwrap().public_key(),
            imported.public_key()
        );
    }
    for prefix in [
        "ssh-dss",
        "sk-ssh-ed25519@openssh.com",
        "ssh-ed25519-cert-v01@openssh.com",
    ] {
        assert!(PublicKey::parse(&format!("{prefix} AAAA")).is_err());
    }
}

#[cfg(unix)]
#[test]
fn encrypted_import_and_agent_refusal_never_select_another_signer() {
    use std::{
        env, fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Stdio, time::Duration,
    };
    // Isolate askpass and agent state from the rest of the test process.
    // Never inspect, modify or contact the user's own agent.
    if env::var_os("PATHCHORD_TEST_PRIVATE_AGENT").is_none() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ask = root.join("ask");
        fs::write(&ask,"#!/bin/sh\ncase \"$1\" in *passphrase*) cat \"$PATHCHORD_TEST_PRIVATE_AGENT/prompt\";; *) exit 1;; esac\n").unwrap();
        fs::set_permissions(&ask, fs::Permissions::from_mode(0o700)).unwrap();
        let output = Command::new("openssl")
            .args(["rand", "-hex", "24"])
            .output()
            .unwrap();
        assert!(output.status.success());
        fs::write(root.join("prompt"), output.stdout).unwrap();
        let socket = root.join("agent");
        let command = |name: &std::ffi::OsStr| {
            let mut command = Command::new(name);
            command
                .env("SSH_ASKPASS", &ask)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", ":12345")
                .env("SSH_AUTH_SOCK", &socket)
                .env("PATHCHORD_TEST_PRIVATE_AGENT", root);
            command
        };
        let mut agent = command("ssh-agent".as_ref())
            .args(["-D", "-a"])
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let result = command(env::current_exe().unwrap().as_os_str())
            .args([
                "--exact",
                "encrypted_import_and_agent_refusal_never_select_another_signer",
            ])
            .status();
        let _ = agent.kill();
        let _ = agent.wait();
        assert!(result.unwrap().success());
        return;
    }
    let root = PathBuf::from(env::var_os("PATHCHORD_TEST_PRIVATE_AGENT").unwrap());
    assert_eq!(env::var_os("SSH_AUTH_SOCK").unwrap(), root.join("agent"));
    let path = root.join("encrypted");
    let generated = Signer::generate(&path, KeyType::default(), Protection::Prompt).unwrap();
    let signer = Signer::import(&path).unwrap();
    assert_eq!(generated.public_key(), signer.public_key());
    let data = json!({"batch":"approved"});
    signer.sign(Purpose::Commit, &data).unwrap();
    let agent = Signer::agent(signer.public_key().clone());
    assert!(agent.sign(Purpose::Commit, &data).is_err());
    for confirm in [true, false] {
        let mut add = Command::new("ssh-add");
        add.arg("-q");
        if confirm {
            add.arg("-c");
        }
        assert!(add.arg(&path).status().unwrap().success());
        let reply = agent.sign(Purpose::Commit, &data);
        if confirm {
            assert!(matches!(reply, Err(Error::Refused)));
        } else {
            signer
                .public_key()
                .verify(Purpose::Commit, &data, &reply.unwrap())
                .unwrap();
        }
        assert!(
            Command::new("ssh-add")
                .arg("-d")
                .arg(&path)
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
    }
    fs::write(root.join("prompt"), "").unwrap();
    assert!(Signer::import(&path).is_err());
    assert!(Signer::generate(root.join("empty"), KeyType::Ed25519, Protection::Prompt).is_err());
}
