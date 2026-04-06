# pico-oath

OATH TOTP/HOTP manager for [PicoKeys FIDO](https://github.com/polhenarejos/pico-fido) devices based on Raspberry Pi Pico 2.

## Why

`ykman` (YubiKey Manager) 5.x refuses to connect to PicoKeys devices — it validates the hardware as a genuine YubiKey, even though the OATH applet on PicoKeys is fully functional. `pico-oath` communicates with the applet directly via PC/SC, bypassing `ykman`'s device checks.

## Requirements

- macOS (PC/SC built-in) or Linux with `pcscd`
- Python 3.10+
- `pyscard` — Python PC/SC bindings (bundled with `ykman` via Homebrew)

## Installation

```bash
# The script uses pyscard from ykman's bundled Python environment
brew install ykman

# Shell alias for convenience
echo 'alias pico-oath="/opt/homebrew/Cellar/ykman/$(brew list --versions ykman | awk "{print \$2}")/libexec/bin/python3 /path/to/pico-oath.py"' >> ~/.zshrc
source ~/.zshrc
```

## Usage

### Add a TOTP account

```bash
# Basic
pico-oath add myaccount JBSWY3DPEHPK3PXP

# With issuer (recommended)
pico-oath add --issuer GitHub username JBSWY3DPEHPK3PXP

# SHA256, 8 digits
pico-oath add --issuer AWS root -a SHA256 -d 8 JBSWY3DPEHPK3PXP
```

### Generate OTP codes

```bash
# All codes
pico-oath code

# Filter by name
pico-oath code github
```

### List accounts

```bash
pico-oath list
```

### Delete an account

```bash
pico-oath delete "GitHub:username"
```

### Applet info

```bash
pico-oath info
```

### ykman-compatible syntax

```bash
pico-oath accounts add username SECRET --issuer GitHub
pico-oath accounts code
pico-oath accounts list
pico-oath accounts delete "GitHub:username"
```

## Supported algorithms

| Parameter | Values |
|-----------|--------|
| Type | TOTP (default), HOTP |
| Hash | SHA1 (default), SHA256, SHA512 |
| Digits | 6 (default), 8 |

## How it works

The script talks to the OATH applet (AID `A0000005272101`) on the PicoKeys device via PC/SC APDU commands:

- `SELECT` — select the applet
- `PUT` (0x01) — store a credential
- `LIST` (0xA1) — list stored credentials
- `CALCULATE ALL` (0xA4) — generate all TOTP codes
- `DELETE` (0x02) — remove a credential

## Tested with

- Raspberry Pi Pico 2 + [PicoKeys FIDO](https://github.com/polhenarejos/pico-fido) firmware 7.4.0
- macOS (Apple Silicon)
- `ykman` 5.9.0 (Python environment with `pyscard` only)
