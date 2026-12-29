# M5StickC Plus 2 — FIDO2 BLE Authenticator

> **Honest warning:** this is **not a YubiKey**. The ESP32 has no certified secure
> element. Private keys live in ordinary flash memory and can be extracted with
> physical access to the board. The BLE transport is not a certified FIDO
> transport either. Treat this project as educational/experimental, not as a
> replacement for a hardware security key.

FIDO2/CTAP2 authenticator firmware for the **M5StickC Plus 2** using the standard
FIDO BLE GATT transport. Hosts are Chrome/Edge on Windows or Chrome on Android;
no companion app is required.

## Features

- FIDO GATT service `0xFFFD` with Control Point, Status, Control Point Length and
  Service Revision characteristics; FIDO BLE fragmentation/reassembly.
- CTAP2: `getInfo`, `makeCredential`, `getAssertion`, `getNextAssertion`,
  `clientPIN`, `reset`, `selection` (`0x0B`) and `cancel`, plus transport-level
  `PING` / `KEEPALIVE` / `CANCEL`.
- ES256 (`alg = -7`). Physical confirmation with button **A** on every
  interactive operation. Button **B** cycles forward (hold = reject), button
  **C** cycles backward (hold = power off). Confirmation timeout is 30 s and
  returns `CTAP2_ERR_USER_ACTION_TIMEOUT`.
- Top bar shows BLE state and battery level on every screen, including
  registration and authentication prompts.
- Cancellation from the OS (CTAP `CANCEL` or BLE disconnect) immediately closes
  the on-device prompt and returns to idle.
- All credentials are stored as discoverable, even if the client did not request
  `rk=true`. That is required for sites that call `getAssertion` without an
  `allowList`. Credential IDs contain the RP binding and an AES-GCM-encrypted
  private key.
- Multiple accounts per RP ID. On explicit on-device selection, only the chosen
  assertion is issued (`userSelected=true`); without selection, assertions can be
  walked through with `getNextAssertion`.
- PIN/UV auth protocol 1 (`getPINRetries`, `getKeyAgreement`, `setPIN`,
  `changePIN`, `getPINToken`), 8 attempts before lockout.
- Credentials, PIN state and the device secret are stored in the `fido2` NVS
  namespace and survive reboot. If NVS initialization fails, the firmware stays
  fail-closed: BLE is disabled instead of falling back to RAM storage.
- The screen shows the RP ID / user name. While waiting for the button, the host
  receives correctly fragmented `KEEPALIVE` frames (`PROCESSING` / `UPNEEDED`).

## Requirements

- PlatformIO Core (CLI)
- Python 3
- MinGW-w64 on Windows (`gcc` / `g++` in `PATH`) for native tests
- `python -m pip install "bleak>=1.0"` for the BLE smoke test
- Chrome/Edge on Windows or Chrome on Android

## Installation

```bash
git clone https://github.com/SHOROOP/m5fido.git
cd m5fido
python -m platformio run -e m5stack-stickc-plus2
python -m platformio run -e m5stack-stickc-plus2 -t upload --upload-port COM5
python -m platformio device monitor -b 115200
```

Replace `COM5` with your serial port, or omit `--upload-port` and let PlatformIO
detect it. If PlatformIO installed the `pio` command, `pio run ...` is an
equivalent shortcut.

The firmware uses the `huge_app.csv` partition layout. A normal upload writes
the new partition table and keeps NVS data. `-t erase` is a factory wipe only:
it destroys the device secret, PIN state, credentials and BLE bonds.

## Usage

### Power on and pair

1. Flash `m5stack-stickc-plus2` and keep the board powered. GPIO 4 is held HIGH
   in `setup()`; releasing it powers the device off.
2. In Windows: **Settings → Bluetooth & devices → Add device → Bluetooth**, then
   select **M5Stick FIDO2**. On Android: **Settings → Connected devices → Pair
   new device**. The device shows a 6-digit **PIN** on screen; the host's pairing
   dialog asks for it. Type the PIN on the host, not on the device: there is
   nothing to press there. A wrong PIN ends with **Pairing failed - re-pair**.
3. On success the bond is stored and the PIN screen disappears; later
   connections reuse the bond without a PIN. Because the PIN is only six digits,
   do the **first pairing in a private place** and check the screen before typing
   it on the host.
4. Pair **before** the first WebAuthn request: browsers require a bonded link for
   CTAP commands.
5. The first boot of this firmware removes all old *just-works* bonds once, so
   devices paired with an earlier firmware must pair again with the PIN.

### WebAuthn

1. Open a site such as `webauthn.me` or `webauthn.io` in Chrome/Edge on Windows
   or Chrome on Android.
2. Register a passkey and confirm with **A**. The RP ID is shown on screen.
3. Authenticate on the same site; confirm with **A**. Holding **B** rejects the
   operation; waiting 30 s produces a timeout.
4. With multiple accounts for one RP ID, the device shows a **Select account**
   prompt. **B**/**C** move through the list and **A** confirms. Only the chosen
   credential is signed.
5. A PIN can be set with a CTAP client that implements `clientPIN`. Windows does
   not open its PIN/UV dialog because `getInfo` reports `uv=false`.

### Buttons and settings

- On the idle screen, hold **A** for about 1 s to open **Settings**. This gesture
  is ignored while a CTAP request is active.
- **Orientation**: `Portrait`, `Landscape A` (default) or `Landscape B`. Saved in
  NVS under `uirot`; if the write fails, the menu shows `Not saved`.
- **Accounts**: browse stored accounts (`NN rpId / userName`) with **B**/**C**.
  `Delete stored accounts only` removes stored credential records; it does
  **not** run CTAP `factoryReset()` — PIN, device secret and already issued
  self-contained IDs remain valid. A factory reset is needed to revoke those
  old IDs. Deletion requires a second **A** press; **B**/**C** cancel it.
- Hold **C** to power off.

## Testing

Native tests do not need a board (201 test cases, including
`test_dispatch_selection`). On Windows, add MinGW-w64 to `PATH` first:

```powershell
$env:PATH = "<path-to-mingw64>\bin;$env:PATH"
python -m platformio test -e native -v
```

Build both firmware configurations:

```bash
python -m platformio run -e m5stack-stickc-plus2
python -m platformio run -e selftest
```

### Self-test

```bash
python -m platformio run -e selftest -t upload
python -m platformio device monitor -b 115200
```

The self-test checks random byte generation, SHA-256, P-256 key generation, ECDH
on that pair, ECDSA signing of a 32-byte hash, and AES-GCM encrypt/decrypt of
16 bytes. Serial output is `SELFTEST OK` or `SELFTEST FAIL: <step>`. The normal
application logic is not started in this build. A physically connected board is
required to see the log.

### Manual BLE check (nRF Connect)

1. The device advertises as **M5Stick FIDO2** with 16-bit service `0xFFFD`. Its
   canonical 128-bit UUID is `0000FFFD-0000-1000-8000-00805F9B34FB` — **not**
   `F1D0FFF0-…` (the `F1D0FFF*` prefix is used for characteristics only).
2. Characteristics: `F1D0FFF1-…` (Control Point, write / write-no-response),
   `F1D0FFF2-…` (Status, notify, CCCD `0x2902`), `F1D0FFF3-…` (Control Point
   Length, read = `02 00` = 512) and `F1D0FFF4-…` (Service Revision, read = `20`).
3. Subscribe to Status and write the PING frame `81 03 00 61 62 63` to Control
   Point. The same frame must come back on Status, which verifies the full
   write → reassembly → notify → fragmentation path.
4. CTAP2 replies use `0x83` frames with `status || CBOR` (`0x00` on success);
   errors are `0xBF || status`.

### Browser-free smoke test

```bash
python -m pip install "bleak>=1.0"
python tools/ctap_probe.py
python tools/ctap_probe.py "M5Stick FIDO2"
```

On Windows, the OS can own the FIDO service `0xFFFD` and deny direct GATT
access. Use Linux/BlueZ for this probe if that occurs.

The script reads Length (`F1D0FFF3`) and Revision (`F1D0FFF4`), sends the
initiating frame `83 00 03 A1 01 04` (CTAP `getInfo`), reassembles the reply and
prints hex. Expected values: Length `02 00`, Revision `20`, cmd `0x83`, status
`0x00`, and CBOR containing `FIDO_2_0`, `ble` and `alg -7`. Exit code 0 means all
checks passed.

Registration and authentication were verified on real hardware with
Windows/Chrome on `webauthn.me` and `webauthn.io`, including BLE pairing
with the on-screen PIN (one-time legacy bond removal, wrong-PIN rejection
and re-pairing). The normal firmware was flashed and checked on an
M5StickC Plus 2 over COM5. The separate `FIDO_SELFTEST` image still needs
to be exercised on hardware; buildability and
`python -m py_compile tools/ctap_probe.py` were verified.

## Project structure

- `src/ble/` — GATT transport, advertising, pairing and framing.
- `src/cbor/`, `src/ctap/` — CBOR codec and CTAP2 parser/dispatcher.
- `src/crypto/`, `src/storage/` — mbedTLS crypto, NVS backend and credential store.
- `src/fido2/` — authenticator logic (`makeCredential`, `getAssertion`, `clientPIN`, `reset`, `selection`).
- `src/settings/` — settings store (orientation, sound, BLE bond migration) and account management.
- `src/ui/` — M5Unified UI and the hardware-independent `Ui` interface.
- `src/util/` — shared byte helpers and the CTAP cancel flag.
- `tests/` — native Unity tests and fakes; `tools/ctap_probe.py` — BLE smoke test.
- `platformio.ini` — `native`, `m5stack-stickc-plus2` and `selftest` environments.

## Limitations

- **No secure element.** Private keys are encrypted in software with AES-GCM
  using a device secret. That secret is itself stored in NVS next to the
  ciphertext, so a physical flash dump reveals both. Flash encryption and secure
  boot are **not** enabled; NVS encryption on ESP32 would require flash
  encryption (and eFuse burning). Adding an external secure element is the
  practical no-eFuse way to get a hardware root of trust.
- Only `FIDO_2_0` is advertised. CTAP 2.1 is not supported: no
  `credentialManagement`, `config`, `largeBlobs` or `bioEnrollment`.
- `getInfo` reports `uv=false`, so Windows does not open its PIN/UV dialog and
  uses button confirmation (`up`). The `clientPIN` commands are implemented but
  Windows does not call them; a different CTAP client is needed to set a PIN.
- `clientPIN` subcommand `0x09`
  (`getPinUvAuthTokenUsingPinWithPermissions`, CTAP 2.1) is not implemented;
  only CTAP 2.0 `getPINToken` (`0x05`) is. Set PIN, Change PIN and
  `getPINToken` require confirmation with **A**. There is no
  `PIN_AUTH_BLOCKED` code (lockout is reported as `PIN_BLOCKED`). Issued
  PIN/UV tokens are valid for 60 s after the last successful use.
- `up=false` is honoured as a silent credential probe: the assertion is signed
  without a prompt, with the UP flag clear, and without an account picker.
  The probe does not persist a signature counter increment. Chrome sends one
  such probe before the real request, so a website login shows a single **A**
  press. Every request with `up=true` (the default when the option is absent)
  still requires explicit approval. The UV bit is set only after a valid
  PIN/UV token.
- If `nvs_flash_init()` returns `ESP_ERR_NVS_NEW_VERSION_FOUND` or
  `ESP_ERR_NVS_NO_FREE_PAGES`, the firmware does **not** erase NVS automatically.
  BLE stays disabled and the error is printed to Serial. Recovery requires a
  manual erase of the NVS partition (for example `esptool.py erase_flash`), which
  destroys all keys, PIN state and BLE bonds.
- `KEEPALIVE` is sent as a complete CTAP BLE frame (`0x82 00 01 <status>`).
  Earlier two-byte frames (`82 <status>`) were rejected by Windows as a broken
  first packet (`FirstPacket`, `0x8007000D`).
- The `rk` flag in `makeCredential` is ignored: every credential occupies NVS
  (maximum 25). This intentional deviation from CTAP lets sites work without
  `allowCredentials`. Old non-resident credentials from earlier firmware are
  still found by ID but cannot be used in `getAssertion` calls without an
  `allowList`; re-register them.
- On-device account selection appears only when multiple discoverable
  credentials match. If the browser supplies exactly one ID in `allowList`
  (for example `webauthn.io`), no alternative is offered.
- Only Chrome/Edge on Windows and Chrome on Android are supported. macOS/iOS are
  not supported because those browsers do not use the standard FIDO BLE
  transport.
- Out of scope: U2F/CTAP1, FIDO over USB HID, PIV, OpenPGP, TOTP, BLE HID
  keyboard, biometrics, manufacturer attestation certificates, CTAP 2.1
  permissions/RP-scope, flash encryption and secure boot.
- PINs, PIN tokens and private keys are never logged to the serial port.

## License and redistribution

**MIT License** — permissive and donation-friendly. See [`LICENSE`](LICENSE) for
the full text.

You may use, copy, modify, merge, publish, distribute, sublicense and/or sell
copies of this software, including in commercial and closed-source products.
The only requirement is to keep the copyright notice and permission notice in
all copies or substantial portions. The software is provided "as is", without
warranty.

Author: Alex Petrin (SHOROOP)

Donations are voluntary appreciation, not a license fee. They neither restrict
use of the source code nor grant any additional rights.

## Donations

If you find this project useful, you can support it with USDT on TRC20:

```text
TBmMFiqdzbSKjE9HmpBdrU5A47VMqEpqst
```
