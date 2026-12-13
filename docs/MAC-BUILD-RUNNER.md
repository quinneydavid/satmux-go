# Brief: Mac mini as the satmux build runner

Hand-off brief for whoever sets up the Mac mini (an agent with a shell on the Mac, the lab operator,
or the owner). Self-contained: read this, then the files it points to.

## Goal

The Mac mini builds and tests the satmux Apple apps from GitHub Actions, without anyone logging in
to build by hand:

* every pull request that touches `apple/**`: SatmuxKit tests, the Swift tunnel engine over
  Network.framework TLS against a real relay, and an unsigned build of the iOS and macOS apps;
* a `v*` tag or *Run workflow*: signed archives of both apps uploaded to TestFlight.

The build itself is `scripts/build-apple.sh` (`--check`, `--archive`, `--upload`; read its header).
The workflow is `ci/github-workflows/apple.yml`.

## Done when

1. `scripts/build-apple.sh --check` passes on the Mac (in the runner's user account).
2. One TestFlight build of each app (iOS/iPadOS and macOS) from `scripts/build-apple.sh --upload`
   is visible in App Store Connect.
3. A self-hosted runner labelled `satmux-mac` shows *Idle* under the repo's
   *Settings → Actions → Runners*, and survives a reboot of the Mac.
4. After the workflows are installed (see *Blocked by*): the `apple` check is green on a pull
   request and ran on `satmux-mac`; *Run workflow* uploads a TestFlight build.
5. No secret is in the repo, in repository variables, or in a job log: the App Store Connect key
   exists only as a file on the Mac, referenced from the runner's `.env`.

## Needed from the owner first (only they can do or decide these)

| Item | What | Where it goes |
|------|------|---------------|
| Team ID | Apple Developer team id (10 characters, *Membership details*) | repo variable `SATMUX_TEAM_ID` |
| Bundle ID | reverse-DNS id for the app, e.g. `com.yourname.satmux`; the tunnel is `<id>.tunnel` | repo variable `SATMUX_BUNDLE_ID` |
| App IDs | in *Certificates, Identifiers & Profiles*: register `<id>` and `<id>.tunnel`, both with **Network Extensions** and **Keychain Sharing** | Apple account |
| Devices | one registered device **per platform**: an iPhone or iPad for iOS, a Mac for macOS (the build Mac itself works); archives are signed for development first | Apple account |
| App record | in App Store Connect: *New App* with bundle id `<id>`, platforms **iOS** and **macOS** (one record) | Apple account |
| API key | App Store Connect → *Users and Access → Integrations → App Store Connect API*: new team key, role **Admin** (only Admin keys get cloud-managed distribution certificate access, and a key's access cannot be edited later); note Key ID and Issuer ID, download `AuthKey_<KEYID>.p8` (downloadable once) | the `.p8` goes onto the Mac only |
| Export compliance | the apps declare `ITSAppUsesNonExemptEncryption = NO` (only the OS's TLS and CryptoKit); confirm that matches the account's answer | — |
| GitHub admin | someone with admin on `<owner>/satmux` to create the runner token, the variables and the `testflight` environment | GitHub |

## Blocked by

* **PR #1 merged** (`satmux v4`): the apps, `scripts/build-apple.sh` and this brief live on main after it.
* **Installing workflows** needs the repo's `.github/workflows/` to be writable (ShipOps request
  #21: shipops PR #44 + `workflows: write` for the ShipOps GitHub App). Steps 1–4 below do not need it.

## Steps (in order; check each before going on)

### 1. A separate macOS user

Create a standard user, e.g. `satmux-ci`, log in once, and keep it logged in (fast user switching;
enable automatic login only if the Mac is physically secure). Do everything below as that user.
Why: runners of one user can read each other's files; the Mac already runs a runner for another org.
**Check:** `whoami` → `satmux-ci`.

### 2. Toolchain

```bash
# Xcode 16 or newer from the App Store or developer.apple.com, then:
sudo xcode-select -s /Applications/Xcode.app
sudo xcodebuild -license accept && sudo xcodebuild -runFirstLaunch
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"   # if missing
brew install xcodegen uv
```

`uv` provides a Python with TLS 1.3 for the live relay test (the system python3 lacks it).
**Check:** `xcodebuild -version` ≥ 16, `xcodegen --version`, `uv --version`.

### 3. First compile (unsigned)

```bash
git clone https://github.com/<owner>/satmux.git ~/satmux && cd ~/satmux
scripts/build-apple.sh --check
```

The app code has never been compiled (it was written on Linux). If this fails, **do not patch the
code on the Mac**: post the failing output (the first errors, about 50 lines) on the request or to the
satmux project agent, which fixes it in a pull request; pull and rerun.
**Check:** ends with `compile check passed`, and the log shows `probe OK` with `transport: nw`.

### 4. Signed build and first TestFlight upload (by hand, once)

```bash
cd ~/satmux
mkdir -p ~/.appstoreconnect && chmod 700 ~/.appstoreconnect   # put AuthKey_<KEYID>.p8 here, chmod 600
export SATMUX_TEAM_ID=<team id> SATMUX_BUNDLE_ID=<bundle id>
export ASC_KEY_ID=<key id> ASC_ISSUER_ID=<issuer id> ASC_KEY_PATH=$HOME/.appstoreconnect/AuthKey_<KEYID>.p8
scripts/build-apple.sh --archive --platform ios     # signing works?
scripts/build-apple.sh --upload                     # both apps to TestFlight
```

The team needs **a registered device per platform** (*Certificates, Identifiers & Profiles → Devices*):
an iPhone or iPad for the iOS archive, a Mac for the macOS archive (the build Mac itself works; its
Provisioning UDID is in *System Information → Hardware*). The archive is signed automatically for
development, which needs a development profile with a device of that platform, and the
export re-signs it for App Store distribution, with Xcode creating the App Store profiles and
cloud-managed distribution certificates through the API key. The script then checks that the
exported app and its tunnel extension carry an Apple Distribution signature, the Network Extension
entitlement and the `<team id>.<bundle id>.shared` keychain group, and stops before uploading if not.
A *cloud signing permission* error means the API key is not an Admin key: create a new team key
with the Admin role (existing keys cannot be changed). `No profiles for '<id>.tunnel'` means the App ID lacks Network
Extensions (owner, table above). For macOS the `.pkg` also needs a Mac Installer Distribution
certificate, which the export creates the same way.
**Check:** both builds appear under TestFlight in App Store Connect after processing (10–30 min).

### 5. Register the runner

Repo *Settings → Actions → Runners → New self-hosted runner* (macOS, ARM64), then in
`~/actions-runner-satmux` (a new folder; do not reuse the work runner's):

```bash
./config.sh --url https://github.com/<owner>/satmux --token <token from that page> \
  --name mac-mini-satmux --labels satmux-mac --unattended
cat > .env <<EOF
ASC_KEY_ID=<key id>
ASC_ISSUER_ID=<issuer id>
ASC_KEY_PATH=/Users/satmux-ci/.appstoreconnect/AuthKey_<KEYID>.p8
EOF
chmod 600 .env
./svc.sh install && ./svc.sh start
```

**Check:** the runner is *Idle* on GitHub; after a reboot (with the user logged in) it is *Idle* again.

### 6. Repository settings

* Variables (*Settings → Secrets and variables → Actions → Variables*): `SATMUX_MAC_RUNNER=satmux-mac`,
  `SATMUX_TEAM_ID`, `SATMUX_BUNDLE_ID`.
* Environment `testflight` (*Settings → Environments*); add the owner as required reviewer if uploads
  should wait for approval.

**Check:** `gh variable list -R <owner>/satmux` shows the three variables.

### 7. Install the workflows (after request #21 is done)

In a branch `shipops/satmux/workflows`: copy `ci/github-workflows/ci.yml` and `apple.yml` to
`.github/workflows/`, open a PR; the owner merges it through ShipOps ("merge N").
**Check:** on that PR the `apple / check` job ran on `mac-mini-satmux` and is green; then
*Actions → apple → Run workflow* uploads a TestFlight build.

## Report back

When done (or stuck), report on the request: which steps passed, the TestFlight build numbers,
the runner name, and any error output. Never paste the `.p8`, its contents, or the `.env`.
