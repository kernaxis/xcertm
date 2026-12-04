# Getting started

Install XCertM on the NAS or server that will use the certificate, following the
[installation guide](installation.md). You need a domain you control and API
credentials for its DNS provider. You do not need to open an incoming HTTP port.

The examples below name the certificate `web`. Replace the sample email,
domains and credentials with your own. Commands use `sudo` so the same setup
works for DSM and for system directories on Linux.

## Synology DSM

Create a private file named `xcertm.yaml` before adding your credentials:

```sh
touch xcertm.yaml
chmod 600 xcertm.yaml
```

Open it in your text editor and use the configuration below. This example uses
Cloudflare and asks DSM to create a separate certificate entry for XCertM:

```yaml
version: 1

acme:
  email: you@example.com
  accept_tos: true

dns_providers:
  dns:
    type: cloudflare
    zone: example.com
    api_token: "YOUR_CLOUDFLARE_TOKEN"

destinations:
  local:
    type: dsm

certificates:
  web:
    domains: [nas.example.com]
    dns_provider: dns
    destinations: [local]
```

Use a Cloudflare token with **Zone Read** and **DNS Edit** permissions for your
zone. Keep the file private. `accept_tos: true` accepts
the certificate authority's terms when registering your account. XCertM reads
this file only when you pass `--config ./xcertm.yaml`.

Continue with [requesting your certificate](#request-your-certificate).

After deploying the trusted certificate, open **Control Panel → Security →
Certificate → Settings** in DSM and assign it to the services that should use
it. The new entry is named `XCertM: web (local)`. It does not automatically
replace your default certificate or take over existing service assignments.
Later deployments reuse this entry and update its assigned services.

## Linux

Use the Cloudflare configuration above, but replace the entire `destinations`
section with:

```yaml
destinations:
  local:
    type: filesystem
    directory: /etc/xcertm/web
```

Create the destination before deploying:

```sh
sudo mkdir -p /etc/xcertm/web
```

Use a fresh directory: XCertM refuses to overwrite preexisting certificate files
on the first deployment. After deployment it contains:

| File | Use |
| --- | --- |
| `fullchain.pem` | Certificate and issuer chain |
| `privkey.pem` | Private key; keep it private |

Configure your application to read these files and reload it after each
deployment. With these `sudo` commands, the files are readable only by root;
check how your application loads certificates. Do not change the generated
files or their permissions between deployments. XCertM does not reload Linux
services; see the [deployment guide](architecture/deployment.md#filesystem-target)
for details.

## Using OVH

Use the same DSM or Linux configuration, replacing the entire `dns_providers`
section with:

```yaml
dns_providers:
  dns:
    type: ovh
    endpoint: ovh-eu
    zone: example.com
    application_key_file: ./ovh-application-key
    application_secret_file: ./ovh-application-secret
    consumer_key_file: ./ovh-consumer-key
```

Create these three files beside `xcertm.yaml`, then fill each with the matching
OVH credential using your text editor:

```sh
touch ovh-application-key ovh-application-secret ovh-consumer-key
chmod 600 ovh-application-key ovh-application-secret ovh-consumer-key
```

The credentials must permit reading, adding and removing TXT records and
refreshing your DNS zone. For OVH Canada or US, use `ovh-ca` or `ovh-us`.
See the [credential reference](architecture/configuration.md#credentials)
for permissions and environment-variable alternatives.

## Request your certificate

First, request a test certificate without deploying it:

```sh
sudo xcertm issue --config ./xcertm.yaml --certificate web --staging
```

This uses Let's Encrypt's test environment. Its certificates are **not trusted
by browsers**. When the test succeeds, request and deploy a trusted certificate:

```sh
sudo xcertm issue --config ./xcertm.yaml --certificate web --deploy
```

The sample configuration uses production by default. If you copy another
configuration, ensure its `acme.environment` is not set to `staging` before
deploying to a live service. There is no need to delete the earlier test
certificate or change the `web` name.

For a wildcard or several domain names, change `domains`, for example:

```yaml
domains: [example.com, "*.example.com"]
```

If a command is interrupted, repeat it with the same configuration and flags.
Keep XCertM's saved files so it can resume. For a DNS propagation timeout, see
[DNS troubleshooting](architecture/configuration.md#dns-propagation-troubleshooting).

## Renew and inspect

```sh
sudo xcertm renew --config ./xcertm.yaml --all --deploy
sudo xcertm list
sudo xcertm show web
```

`renew` requests a replacement when needed. `list` shows expiry dates and where
certificates were deployed; `show` displays more details. Both test and trusted
certificates can appear, labeled `staging` and `production` respectively.

`renew` logs the remaining validity and the effective renewal threshold. The
default threshold is the final third of the certificate's lifetime; set
`renew_before` to override it. With `--deploy`, destinations already holding the
same generation are verified and skipped, without rewriting files or running
callbacks. New or outdated destinations receive the stored generation even
when renewal is not due. An unfinished deployment does not delay renewal: the
destination receives the latest generation the next time it is deployed.

To explicitly republish the saved certificate and rerun its DSM callbacks:

```sh
sudo xcertm deploy --config ./xcertm.yaml --certificate web --force
```

`deploy --force` does not issue a certificate. It overwrites output files changed
by another writer, adopts existing files XCertM never published, and reruns
every callback. It retains path, permission and binding checks. `renew --force`,
in contrast, requests a new certificate generation.

Only content counts as a change: a different mode or owner on an output file is
kept as is (DSM itself sets archive files to `0400`), except unsafe private-key
permissions, which are always refused. On DSM, a file whose content changed
since XCertM last wrote it is overwritten with a warning. On a filesystem
destination, the run stops and lists the changed files:

```text
deployment files changed since xcertm last published them
  /etc/example/tls/fullchain.pem: content differs from the version xcertm last published
  action: if this change is expected, `xcertm deploy --force` overwrites these files; ...
```

Identify the other writer before forcing: another tool, or another destination
configured on the same files, would overwrite the certificate again.

To check for renewal every day, schedule this command as root with **DSM Task
Scheduler** or **cron**, replacing the paths with your actual locations:

```sh
/usr/local/bin/xcertm renew --config /absolute/path/to/xcertm.yaml --all --deploy
```

Use the scheduler's output/error notifications to notice failed runs. For Linux,
arrange your application's reload separately. Keep using the same configuration
and saved-data location for manual and scheduled commands.

XCertM keeps certificates, private keys and progress in `/usr/local/share/xcertm`
on DSM and `/var/lib/xcertm` on Linux. Back up that directory securely along with
your configuration and credential files. Do not delete it between runs. See
[storage settings](architecture/configuration.md#store-selection-and-permissions)
if you need another location.

## Partial DSM deployments

If a DSM callback fails, XCertM continues with the other assigned services and
reports `partial` with a nonzero exit code. Each service shows whether its files
were published and whether its callback succeeded, failed, was unavailable or
is still pending, with the cause of a failure (exit status, signal or timeout,
and duration; never the script's output). Check the details with:

```sh
sudo xcertm show web
```

`callback-succeeded` means the DSM callback completed successfully. It does not
verify that the service is running or that clients see the new certificate.
Native package TLS reloaders are preferred when DSM declares them; older
packages and built-in services can use their legacy callbacks.

For a registered package service with no declared or legacy callback,
`activation=not-available` means its files were published without service
activation. This is a recorded limitation, not a successful reload, and does
not leave the deployment pending. A declared callback that is missing, unsafe
or fails remains an error. In particular, a nonzero native exit code is not
ignored just because a package might be unused.

After resolving an activation error, repeat the deployment with the same
configuration:

```sh
sudo xcertm deploy --config ./xcertm.yaml --certificate web
```

XCertM rewrites only files whose content differs and retries only the callbacks
that have not succeeded. Services assigned to the DSM entry are read again at
each run: reordering is ignored, and added or removed services are reported.
Do not delete the saved state or request another certificate to resolve a
service reload error. See [deployment and recovery](architecture/deployment.md#dsm-target)
for callback selection and remaining limitations.

The first run after upgrading from a version that used deployment journals
rewrites nothing that is already up to date but reactivates every DSM service
once; run it outside busy hours.

## Without a configuration file

All certificate operations also accept command-line options. For example, with
a private Cloudflare token file and an existing destination directory:

```sh
sudo xcertm issue --staging --certificate web \
  --email you@example.com --accept-tos \
  --dns cloudflare --zone example.com --cloudflare-token-file ./cloudflare-token \
  --domain example.com --domain '*.example.com' \
  --destination local --type filesystem --directory /etc/xcertm/web
```

The token file must have mode `0600` or `0400`. This example obtains a test
certificate without deploying it. The [command reference](architecture/configuration.md)
describes all flags and how to deploy or renew without YAML.
