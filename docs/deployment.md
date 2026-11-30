<!-- Moved out of README.md so the README can stay a landing page.
     Content is unchanged except for the heading level and cross-links. -->

# Deploying on Docker / Kubernetes

The instructions above assume a VM/bare-metal `wazuh-dashboard` install
managed by systemd. If your Wazuh dashboard already runs as a container
(docker-compose, a Helm chart, or a raw Deployment manifest), the easiest
path by far is to **not restructure that deployment at all** - just layer
this plugin's zip onto the same base image you already use, push the
result to your registry, and swap the image reference. Everything else
(volumes, networking, the rest of the Wazuh stack) stays exactly as it is.

**Prebuilt images.** Every supported Wazuh release has a ready-made image on
GitHub Container Registry: the official `wazuh/wazuh-dashboard:<version>` with
the matching plugin zip preinstalled and nothing else changed (same entrypoint,
user, volumes and environment variables). Tags are the Wazuh version, plus a
`-wam<plugin version>` tag pinned to the plugin release:

```bash
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10-wam2.0.4
```

Swap it in for `wazuh/wazuh-dashboard:4.14.10` in your compose file or
manifest. The images are built by `.github/workflows/publish-images.yml`
from `docker/Dockerfile`, which downloads the zip and its checksum from the
GitHub release and verifies the checksum before installing. The same
Dockerfile builds any supported pair locally:

```bash
docker build -f docker/Dockerfile \
  --build-arg WAZUH_VERSION=4.14.10 --build-arg OSD_VERSION=2.19.6 \
  --build-arg PLUGIN_VERSION=2.0.4 -t wazuh-dashboard-alert-manager:4.14.10 .
```

Or build a custom image yourself:

```dockerfile
FROM wazuh/wazuh-dashboard:4.14.10

COPY wazuhAlertManager-2.19.6.zip /tmp/wazuhAlertManager.zip

RUN /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install \
      file:///tmp/wazuhAlertManager.zip --allow-root
```

Push it to your registry, then change **only** the image reference in
whatever you already use to run the dashboard - the `image:` line of the
`wazuh-dashboard` service in `docker-compose.yml`, the `image` field in
your Helm `values.yaml`, or the container image in a raw `Deployment`
manifest. Do not otherwise restructure your existing Wazuh
docker-compose/K8s deployment.

- **Encryption key as an env var, not a systemd drop-in - only if you use
  AI analysis.** As on a VM install, this plugin needs no configuration
  to copy alerts and manage cases; the encryption key is only required
  if you plan to use the optional AI analysis feature. If you do, set
  `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` as a container env var (Docker) or
  via a Kubernetes `Secret` + `envFrom` (K8s), instead of the systemd
  drop-in used in the VM instructions above. **All replicas/pods must be
  given the exact same value.** AI-analysis provider keys are encrypted
  by whichever replica saved them, and must be decryptable by whichever
  replica later serves a request - if the value differs across pods,
  decryption fails as soon as a request is routed to a different pod
  than the one that saved it.
- **Stateless/ephemeral pods are fine.** This plugin keeps no meaningful
  state on local disk - everything it reads and writes lives in
  plugin-owned v2 OpenSearch indices (`wazuh-alert-status-v2-*` and
  `wazuh-alert-manager-v2-*`). No PVC is needed for this plugin specifically, and dashboard
  pods can be scaled, replaced, or rescheduled freely.
- **Multi-replica sync is automatic.** The background sync job uses a
  leader-lock document in the plugin's meta index, so it's safe to scale
  the dashboard to N replicas - only one replica runs the periodic
  `wazuh-alerts-*` sync tick at a time; the others detect the held lock
  and skip it automatically. No configuration is needed for this.
- **Version matching still applies.** The plugin zip you `COPY` into the
  image must still match the Wazuh/OSD version of the base image, per
  [SUPPORTED_VERSIONS.md](../SUPPORTED_VERSIONS.md) - same rule as the VM
  install, it just also determines which zip you reference in the
  Dockerfile.
- **Rolling upgrades**: rebuild the custom image with the matching
  plugin zip before or alongside bumping the base `wazuh-dashboard` image
  tag, then roll it out the way you already roll out image updates.
- **Health/readiness probes** work unchanged - this plugin adds no
  probe requirements and no plugin-specific health endpoint; whatever
  probe you already point at the dashboard's own endpoint is sufficient.

---

# Legacy: external cron sync (optional)

The original manual setup (ingest pipeline + external cron script with
hardcoded credentials) still works if you'd rather sync outside the
dashboard process, and disable the built-in job with
`wazuh_alert_manager.sync.enabled: false` (see the snake_case config note
above). See `wazuh-indexer-config/copy_wazuh_alerts.sh`.
This is no longer the recommended path - it re-copies with a full
`_reindex`, which means any status/comment/case work in progress on an
alert whose timestamp falls into a later run's window gets overwritten.

---
