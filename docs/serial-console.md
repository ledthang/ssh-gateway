# Local USB serial console

The serial worker is optional and built separately. It gives a granted human direct console access, not SSH or MCP command approval. Start with a disposable target and a separate path to the gateway. Serial cannot recover a gateway you cannot reach.

## Prepare native Linux Docker

1. Use rootful Docker Engine and Docker Compose on Linux, with normal host UID/GID mapping. Attach one USB-to-serial adapter to that Docker host. Identify it independently, and verify the stable `/dev/serial/by-id/` symlink resolves to the intended character TTY. Do not use a guessed `ttyUSB0`, a broad USB mapping, or a symlink that cannot distinguish two identical adapters.
2. Copy [serial.env.example](../serial.env.example) to `.env.serial`. Set `SERIAL_DEVICE` to that exact by-id path and `SERIAL_DEVICE_GID` to the dedicated nonzero group with read/write permission on that device. Check `stat -Lc 'type=%F mode=%a group=%g' "$device"` with your own verified path in `device`. Prefer a device-specific host udev rule if the adapter does not already have the required group. Do not make the device world-writable.
3. Set the port ID, display label and a fresh UUIDv4 from `uuidgen --random` in `SERIAL_PORT_JSON`. The overlay passes this same enrollment to both the gateway and worker. Never reuse an enrollment UUID for a replacement mapping. Choose the target's baud rate (9600, 19200, 38400, 57600, or 115200). Worker framing is fixed to 8N1 without flow control.
4. Prepare a dedicated empty Unix-socket directory. For the sample path, run `sudo install -d -o 10002 -g 10001 -m 0750 /run/ssh-gateway-serial`. If you change `SERIAL_SOCKET_DIR`, use its exact dedicated absolute host path instead. Do not mount a shared run directory or another service's data. The directory may need recreation after host reboot. Docker does not create it.
5. Configure the gateway's HTTPS reverse proxy before using the overlay: preserve the browser-facing Host and Origin and forward WebSocket upgrades. The overlay forces secure cookies, and the base Compose ports remain loopback-only. A plain HTTP browser cannot sign in to the serial-capable workspace.

## Start and grant

Use the same Compose project name and directory as the existing gateway, if extending one. Preserve its Compose overrides and existing environment; if it already uses a `.env` file, pass `--env-file .env` before `--env-file .env.serial`. Applying the overlay to an existing gateway can recreate that container, so schedule its initial rollout. `serial-worker` is not a gateway dependency; only an explicitly enabled profile or explicitly targeted worker starts it.

Build from the exact reviewed, clean checkout. Set `BUILD_REVISION` to its full commit SHA for both images; the build argument is provenance metadata, not proof of a clean checkout or an authentication mechanism.

```sh
export BUILD_REVISION="$(git rev-parse HEAD)"
docker compose --env-file .env.serial -f compose.example.yml -f compose.serial.yml config -q
docker compose --env-file .env.serial -f compose.example.yml -f compose.serial.yml up -d --build --no-deps ssh-gateway
# Start this only after verifying the physical adapter and target, on a test target first.
docker compose --env-file .env.serial -f compose.example.yml -f compose.serial.yml up -d --build --no-deps serial-worker
```

Before connecting a physical session, inspect the running containers independently. For each service, obtain its container ID using `docker compose` with the same arguments and `ps -q SERVICE`; obtain the exact image ID using `docker inspect --format '{{.Image}}' CONTAINER_ID`; then inspect that image using `docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' IMAGE_ID`. Compare each reported revision with the reviewed checkout. A missing/empty label is unknown, not the current checkout revision. If either revision is unknown or unexpected, keep serial disabled until the images are verified. Rebuilding or retagging an image does not update a running container.

The worker uses only the Python standard library and ships without package installers or third-party Python libraries. It has no network, published ports, privilege, or capability additions. Only it receives the one device with read/write permission. The gateway mounts only the private socket directory, read-only. A human administrator who signed in with MFA must explicitly grant the port in Administration → Users. The recipient signs in with MFA and selects Serial console → Connect serial. The footer shows the line settings reported by the worker after connection, not a guarantee that the target uses those settings. If a profile is not reported, the footer shows Line settings unknown. When updating to the enrollment-bound worker protocol, stop the worker and update both gateway and worker before enabling serial again. Mismatched local versions or enrollment settings cannot connect. For a software-only worker update, verify the existing physical mapping before recreating it. If the mapping changed, create a fresh enrollment. Neither administrator nor SSH permissions imply a serial grant.

## Optional host Console & recovery action

To add **Open serial console** to one host, add `serial_enrollment` to its entry in `RECOVERY_CONSOLES_JSON`. Use its exact host ID, SSH address/port, and the same UUIDv4 as the port in `SERIAL_PORT_JSON`. A serial-only recovery entry does not need a KVM or hypervisor URL. For example:

```json
[{"host_id":1,"address":"example-host.example.com","port":22,"serial_enrollment":"d2753586-a40a-4995-9cb9-b11297759c64"}]
```

The action is private to the host owner by default. The owner can share the card with users who have Terminal access to the host. In either case the action appears only with a separate live MFA serial grant. It opens the tab but never attaches to the TTY or checks connectivity. On a changed host endpoint or enrollment, update the mapping only after independently verifying the physical target.

## Unplug, worker failure, and rollback

A running worker never reopens a disconnected device. Do not use a restart policy, unattended Compose reconciliation/upgrade, or a blind `restart` for this service. Stop only `serial-worker` using the same Compose arguments; verify that it has stopped and no other worker owns the socket. If a crash left `console.sock`, remove only that stale socket from the dedicated directory after confirming the old process is gone. Independently check the same adapter and target/device path and permissions again, then explicitly recreate only `serial-worker` with `up -d --no-deps --force-recreate serial-worker`. For a different adapter or target, first disable the worker, set a fresh enrollment UUID, recreate the gateway, and regrant access before starting the worker. Do not change a running mapping under an old enrollment.

To remove serial, stop the worker and redeploy the gateway without the serial overlay (or explicitly remove its serial environment and bind mount). Keep the existing gateway data volume. Do not use `down -v` for rollback.

## Physical acceptance

PTY and container fixtures are not adapter acceptance. On a test target, verify bidirectional I/O, one controller, idle and active unplug/disconnect, no unintended target reset when starting/stopping the worker or opening/closing the browser session, and no takeover after unplug. Verify gateway reachability independent of the target and an unrelated SSH session surviving worker stop. Keep the worker off if an adapter toggles unsafe modem signals. The worker holds the kernel TTY open from startup until shutdown or fault; it exposes no BREAK or modem-line controls. No console transcript is recorded by the gateway.
