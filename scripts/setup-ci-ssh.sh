#!/usr/bin/env bash
set -euo pipefail
sudo apt-get update -qq
sudo apt-get install -y -qq openssh-server
sudo useradd -m -s /bin/sh testoperator
sudo mkdir -p /home/testoperator/.ssh
ssh-keygen -q -t ed25519 -N '' -f "$RUNNER_TEMP/ci_ed25519"
sudo cp "$RUNNER_TEMP/ci_ed25519.pub" /home/testoperator/.ssh/authorized_keys
sudo chown -R testoperator:testoperator /home/testoperator/.ssh
sudo chmod 700 /home/testoperator/.ssh
sudo chmod 600 /home/testoperator/.ssh/authorized_keys
sudo mkdir -p /run/sshd
sudo /usr/sbin/sshd -p 2222
ssh-keyscan -T 5 -p 2222 127.0.0.1 > "$RUNNER_TEMP/known_hosts" 2>/dev/null
chmod 600 "$RUNNER_TEMP/ci_ed25519" "$RUNNER_TEMP/known_hosts"
echo "TEST_SSH_KEY=$RUNNER_TEMP/ci_ed25519" >> "$GITHUB_ENV"
echo "SSH_MOUNTED_KEYS_DIR=$RUNNER_TEMP" >> "$GITHUB_ENV"
echo "TEST_KNOWN_HOSTS=$RUNNER_TEMP/known_hosts" >> "$GITHUB_ENV"
echo "TEST_SSH_PORT=2222" >> "$GITHUB_ENV"
