#[cfg(target_os = "linux")]
mod executable_writer_lifetime {
    use std::{
        future::Future,
        io::{Read, Write},
        os::unix::{fs::PermissionsExt, process::CommandExt},
        task::Poll,
    };

    use crate::ipset::{IpSetError, IpSetManager, ShellIpSetManager, PRIMARY_SET_NAME};

    #[tokio::test]
    #[allow(unsafe_code)]
    async fn disabled_cleanup_waits_for_a_short_lived_inherited_ipset_writer() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("ipset");
        let marker = directory.path().join("executed");
        let set = directory.path().join(PRIMARY_SET_NAME);
        let script = format!(
            "#!/bin/sh\nprintf 'owned-ipset-script\\n' >> '{}'\n/bin/rm -f -- '{}/'\"$2\"\n",
            marker.display(),
            directory.path().display()
        );
        std::fs::write(&executable, &script).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellIpSetManager::with_test_path(directory.path().to_owned());

        // Control: the real cleanup path executes this exact script and removes the set.
        std::fs::write(&set, "existing set").unwrap();
        super::destroy_ipset_if_present(&manager, PRIMARY_SET_NAME)
            .await
            .unwrap();
        assert!(!set.exists());
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            "owned-ipset-script\n"
        );
        assert_eq!(std::fs::read_to_string(&executable).unwrap(), script);

        // Controls distinguish unrelated exec failures from an inherited writer.
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            manager.destroy(PRIMARY_SET_NAME).await,
            Err(IpSetError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied
        ));
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let parked = directory.path().join("parked");
        std::fs::rename(&executable, &parked).unwrap();
        assert!(matches!(
            manager.destroy(PRIMARY_SET_NAME).await,
            Err(IpSetError::NotInstalled)
        ));
        std::fs::rename(&parked, &executable).unwrap();
        std::fs::write(&marker, "").unwrap();
        std::fs::write(&set, "existing set").unwrap();

        let mut writer = std::fs::File::create(&executable).unwrap();
        let (mut parent, mut child) = std::os::unix::net::UnixStream::pair().unwrap();
        parent
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        child
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let fork = std::thread::spawn(move || {
            let mut command = std::process::Command::new("/bin/true");
            // SAFETY: the child only exchanges fixed bytes over an existing socket before exec.
            unsafe {
                command.pre_exec(move || {
                    child.write_all(&[1])?;
                    child.read_exact(&mut [0])?;
                    Ok(())
                });
            }
            command.status()
        });
        parent.read_exact(&mut [0]).unwrap();
        writer.write_all(script.as_bytes()).unwrap();
        writer
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .unwrap();
        drop(writer);
        let excluded = std::process::Command::new(&executable)
            .arg("destroy")
            .arg(PRIMARY_SET_NAME)
            .output();

        let mut cleanup = Box::pin(super::destroy_ipset_if_present(&manager, PRIMARY_SET_NAME));
        let first = std::future::poll_fn(|cx| Poll::Ready(cleanup.as_mut().poll(cx))).await;
        // Release and reap the child before any assertion on the tested failure.
        parent.write_all(&[1]).unwrap();
        assert!(fork.join().unwrap().unwrap().success());
        assert_eq!(excluded.unwrap_err().raw_os_error(), Some(26));
        let result = match first {
            Poll::Ready(result) => result,
            Poll::Pending => cleanup.await,
        };
        eprintln!("transient inherited writer: cleanup={result:?}");

        // The same artifact executes once the inherited descriptor closes.
        super::destroy_ipset_if_present(&manager, PRIMARY_SET_NAME)
            .await
            .unwrap();
        assert!(!set.exists());
        assert!(std::fs::read_to_string(&marker)
            .unwrap()
            .contains("owned-ipset-script\n"));
        assert_eq!(std::fs::read_to_string(&executable).unwrap(), script);
        assert!(
            result.is_ok(),
            "disabled cleanup must survive the inherited-writer interval: {result:?}"
        );
    }
}
