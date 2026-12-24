# Operating DefSIEM in an air-gapped network

DefSIEM makes **no outbound connections** of its own:

* no telemetry, licence checks or update polling;
* the console loads nothing from the internet;
* certificates come from DefSIEM's own CA or from yours.

Everything that has to cross the gap uses one of two signed artifacts.

## 1. Software: offline installers

Build these on a connected build host with `sudo ./defsiem_build.sh --target offline`. You get one
tarball per target OS:

```
defsiem-1.0.0-el9-x86_64.tar.gz
  install.sh  SHA256SUMS  PYTHON  wheelhouse/*.whl  config/  systemd/  LICENSE
```

Each wheelhouse matches its OS's Python ABI. The build installs every tarball on a clean target image
with `pip --no-index`, which proves it works with no network.

Copy the tarball, together with `SHA256SUMS` and `SHA256SUMS.asc` from the release, across the gap.
Verify it, then install:

```bash
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS
tar xzf defsiem-1.0.0-el9-x86_64.tar.gz && cd defsiem-1.0.0-el9
sudo ./install.sh --role server          # or: --role agent
```

`install.sh` does the following:

* checks its own `SHA256SUMS`;
* creates the `defsiem` service account;
* installs into `/opt/defsiem` without network access;
* writes `/etc/defsiem/<role>.yml`, but never overwrites an existing one;
* installs a hardened systemd unit.

The OS Python must come from your offline distro mirror: `python3.11` on EL8/9, `python3` plus
`python3-venv` on Ubuntu.

**Upgrading:** run the newer installer. Configuration and data are kept. Remove with
`install.sh --uninstall`.

**Containers:** `--target image` writes `defsiem-<v>-<arch>.oci.tar`. Load it into the disconnected
registry with `podman load -i …`, then push it.

## 2. Content: signed update bundles

Detection rules, threat intelligence and agent packages travel as **bundles**: deterministic tarballs
with an Ed25519-signed manifest.

### One-time setup

On an offline signing workstation, create the signing key:

```bash
defsiem bundle keygen --private /secure/defsiem-signing.pem --public defsiem-signing.pub
```

Install `defsiem-signing.pub` on every server and reference it in `server.yml`:

```yaml
bundles:
  trust_keys: [/etc/defsiem/bundle-signing.pub]
```

You can list several keys to rotate keys or allow several authorised publishers.

### Publishing

Lay out the content:

```
content/rules/*.yml        detection rules (see rules.md)
content/intel/*.csv        type,value,source,description,expires
                           e.g.  ip,198.51.100.0/24,cert-feed,known scanner range,2027-06-30
                                 domain,bad.example,cert-feed,c2,
                                 hash,<sha256>,av-team,dropper,
```

Then create and sign the bundle. `--sequence` must increase with every bundle:

```bash
defsiem bundle create --key /secure/defsiem-signing.pem --sequence 42 \
    --rules content/rules --intel content/intel --description "2026-W52 content" \
    --output defsiem-content-42.tar.gz
defsiem bundle verify --trust defsiem-signing.pub defsiem-content-42.tar.gz
```

### Importing on the closed side

From the console: **Administration → Offline update bundle → Verify & import**. Or from the command
line on the server:

```bash
sudo -u defsiem defsiem server import-bundle -c /etc/defsiem/server.yml defsiem-content-42.tar.gz
```

The server rejects the bundle, and changes nothing, if any of these is true:

| Check | Defends against |
|---|---|
| The signer is not in `trust_keys` | Unauthorised content |
| The manifest signature is invalid | Tampering with the manifest |
| A file's SHA-256 differs from the manifest | Tampering with content |
| A file is missing from, or not listed in, the manifest | Smuggled files |
| An absolute path, `..`, or a non-regular file | Path traversal, symlink attacks |
| `sequence` ≤ the last applied sequence | Replay and rollback |
| Any rule fails to compile | Breaking detection |

An accepted bundle is swapped in atomically: rules go to `<rules dir>/bundle/`, intel to
`<intel_dir>/bundle/`, and packages to `<data_dir>/packages/bundle/`. Rules and intel hot-reload with
no restart. Every import, accepted or rejected, is written to the audit log.

## 3. PKI without the internet

* On first start, the server creates its own CA (ECDSA P-384) and server certificate in
  `<data_dir>/pki/`. To use your organisation's PKI instead, point `tls.*` at its files.
* Agents need **only the CA certificate**. Distribute it with the installer or by configuration
  management. Agents create their key pair locally and send only a CSR.
* Enrollment tokens are single-use by default and expire (24 h by default). Create them in the console
  or with `defsiem server token`. Revoke an agent in the console or with `defsiem server revoke <id>`.

## 4. Time

Correlation windows and retention rely on clocks. Run an internal NTP or chrony source inside the
closed network. DefSIEM writes every timestamp in UTC.
