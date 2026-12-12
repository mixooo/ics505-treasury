# Treasury Project — ICS 505 Cryptography

GROUP = `16007157-16007169-16007389`

Built on the official Treasury Student Starter Project. Everything runs on one
laptop (Windows PowerShell commands shown). The secure version is the default;
a deliberate weakness is switched on only with `--weak <name>`.

| Milestone | Owner |
|---|---|
| 1. Secure channel and login (+ attack A1) | Person 1 — JanaOmara |
| 2. The treasury key (+ attack A5) | Person 2 |
| 3. Private spending vote (+ bonus A7) | Person 3 — mixooo |

## 1. Install

Python 3.10 or later and Wireshark (with Npcap, "Support loopback traffic").

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## 2. GROUP

`treasury/config.py` already contains our GROUP (the three student IDs, sorted
and joined with `-`):

```python
GROUP = "16007157-16007169-16007389"
```

GROUP enters every certificate, the handshake signatures, the HKDF info, the
hash `H` (login and proofs) and every signed request.

## 3. Fresh setup (keys and certificates)

Delete all old files, let every program create its own P-256 key pair, then let
the founder issue the certificates:

```powershell
Remove-Item -Recurse -Force runtime -ErrorAction SilentlyContinue
foreach ($n in "server","M1","M2","M3","M4","M5") { python -m treasury.keygen --name $n }
python -m treasury.founder --t 3 --n 5
```

- Private keys stay in each program's own folder `runtime/data/<name>/`.
- Public keys, certificates and `founder.pub` are in `runtime/public/`.
- For other values of n, run `keygen` for `server` and `M1`..`Mn`, then
  `python -m treasury.founder --t <t> --n <n>`.

## 4. Milestone 1 — secure channel, login, signed requests

Each program in its own terminal (activate `.venv` in each).

```powershell
python -m treasury.server                 # terminal 1
python -m treasury.member --name M1       # terminal 2
python -m treasury.member --name M2       # terminal 3
```

A member does the signed handshake, registers its login key once, logs in
interactively and non-interactively, then accepts commands:

| Command | What happens |
|---|---|
| `spend 50 pizza` | signed request, added to the server ledger |
| `tamper 20 cola` | signs, then changes the amount: server rejects (signature INVALID) |
| `replay` | resends the last accepted request: server rejects (seq not larger) |
| `quit` | close the connection |

Scripted form: `python -m treasury.member --name M1 --do "spend 50 pizza" --do quit`

**Certificate refusals (live):**

```powershell
python -m treasury.server
python -m treasury.badcert --kind other-founder   # server: founder signature INVALID
python -m treasury.badcert --kind other-group     # server: wrong group
python -m treasury.badcert --kind wrong-name      # then, in another terminal:
python -m treasury.member --name M1 --port 6000   # M1: wrong name M1 (expected server)
```

**Changed / replayed encrypted frame (live):**

```powershell
python -m treasury.server
python -m treasury.mallory --attack replay-frame
python -m treasury.member --name M1 --port 6000 --do "spend 15 tea" --do quit
# server: frame from M1 REJECTED: nonce counter 0, expected 1 ... connection closed
```

## 5. Attack A1 — unsigned handshake (mandatory)

Mallory's goal: sit between M1 and the server and read everything.

Weak (stage 2 and 3):

```powershell
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --weak unsigned-handshake --do "spend 40 snacks" --do quit
```

Mallory's log shows M1's login (R, e, z, N) and the request in clear. With
`--tamper` she changes the amount, and the server still rejects the request
(signature INVALID): she cannot forge M1's ECDSA signature.

```powershell
python -m treasury.mallory --attack A1 --weak unsigned-handshake --tamper
```

Secure (stage 4): restart the server without `--weak`, keep Mallory running:

```powershell
python -m treasury.server
python -m treasury.member --name M1 --port 6000 --do "spend 70 lunch" --do quit
# M1: handshake REJECTED: server handshake signature missing or INVALID
```

The check is in `treasury/channel.py`, `member_handshake` (server signature on
`["hs-server", GROUP, member, X, Y]`).

## 6. Milestone 2 — the treasury key and attack A5

*(Person 2: commands go here.)*

## 7. Milestone 3 — private spending vote and attack A7

*(Person 3: commands go here.)*

## 8. Wireshark captures

Interface: **Adapter for loopback traffic capture**. Display filter:

```
tcp.port == 5050 || tcp.port == 6000
```

For every capture: `Remove-Item runtime\logs\*.log`, start the programs, start
Wireshark, run the member, stop, **File → Export Specified Packets → Displayed**,
save as `captures/<name>/<name>.pcapng`, stop the programs, then
`Copy-Item runtime\logs\*.log captures\<name>\`.

| Capture | Programs |
|---|---|
| `1_plain` | `server --weak no-encryption`; `member --name M1 --weak no-encryption --do "spend 50 pizza" --do quit` |
| `2_secure` | `server`; `member --name M1 --do "spend 60 coffee" --do quit` |
| `3_A1_mitm` | `server --weak unsigned-handshake`; `mallory --attack A1 --weak unsigned-handshake`; `member --name M1 --port 6000 --weak unsigned-handshake --do "spend 40 snacks" --do quit` |
| `6_replayed_frame` | `server`; `mallory --attack replay-frame`; `member --name M1 --port 6000 --do "spend 15 tea" --do quit` |

Captures 4 and 5 belong to bonus attacks A3 and A4, which we did not choose.

## 9. Tests

```powershell
python -m pytest -q
```

## Project layout

```text
treasury/
  config.py          GROUP, p, q, g (RFC 3526 group 14), ports, t and n
  encoding.py        canonical JSON and the hash H
  keys.py            P-256 keys, PEM files, ECDSA sign/verify
  keygen.py          each program creates its own key pair
  certificates.py    founder-signed certificates and their checks
  founder.py         founder setup (certificates; Milestone 2 setup)
  channel.py         signed ECDH handshake, HKDF, AES-256-GCM frames
  login.py           zero-knowledge login (interactive and non-interactive)
  requests.py        signed requests and sequence numbers
  server.py          treasury server (operations added with @op("name"))
  member.py          member program
  mallory.py         attacks (A1, replayed frame)
  badcert.py         live demo of the certificate refusals
  sharing.py         Milestone 2
  opening.py         Milestone 2
  voting.py          Milestone 3
captures/            Wireshark captures with the logs of the same run
tests/               unit tests
```