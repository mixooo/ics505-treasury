# Treasury Project — ICS 505 Cryptography

GROUP = `16007157-16007169-16007389`

REPORT : https://docs.google.com/document/d/1WJiTCnH7C4quxV0QWlarkBSPK-9eARk3315pTemzNr4/edit?usp=sharing

Built on the official Treasury Student Starter Project. Everything runs on one
laptop (Windows PowerShell commands shown). The secure version is the default;
a deliberate weakness is switched on only with `--weak <name>`.

| Milestone | Owner |
|---|---|
| 1. Secure channel and login (+ attack A1) | Person 1 — JanaOmara |
| 2. The treasury key (+ attack A5) | Person 2 — Eyad Elmoataz |
| 3. Private spending vote (+ bonus A7) | Person 3 — Abdelrahman Rushdy |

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
- The founder also does the Milestone 2 setup: signed commitments
  (`runtime/public/commitments.json`), one share per member
  (`runtime/data/Mi/Mi.share`) and the encrypted vault
  (`runtime/public/vault.json`). `--treasure <file>` chooses the file to lock.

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

After the fresh setup of section 3. Server in terminal 1, members in terminal 2.

**Check shares.** Each member checks `g^s_i = C_0 * C_1^i * ...` against the
founder-signed commitments (this also happens automatically before every
decryption share). A wrong share makes the member send a signed `complaint`
and refuse to take part.

```powershell
python -m treasury.server
python -m treasury.member --name M2 --do check-share --do quit
```

The member asks the server for the commitments (`get-commitments`), checks the
founder's signature on them and keeps its own copy.

**Open the vault with any t members.** `open-vault` first sends the signed
open request (handout step 5), then the member's decryption share with its
proof. Server log: `VAULT OPENED by ...`; the file is saved to
`runtime/data/server/vault_opened.txt`.

```powershell
python -m treasury.member --name M1 --do open-vault --do quit
python -m treasury.member --name M3 --do open-vault --do quit
python -m treasury.member --name M5 --do open-vault --do quit
# second opening with a different set, same file:
python -m treasury.member --name M2 --do open-vault --do quit
python -m treasury.member --name M4 --do open-vault --do quit
python -m treasury.member --name M5 --do open-vault --do quit
```

With only two shares the server stays at `2 of 3 decryption shares` and the
vault does not open.

**Decrypt the total of a closed vote** (section 7): `--do "decrypt <vote>"`
from any t members.

**Other parameters**, e.g. t=4, n=7:

```powershell
Remove-Item -Recurse -Force runtime -ErrorAction SilentlyContinue
foreach ($n in "server","M1","M2","M3","M4","M5","M6","M7") { python -m treasury.keygen --name $n }
python -m treasury.founder --t 4 --n 7
python -m treasury.server --n 7
# then open-vault from any 4 of M1..M7
```

### Attack A5 — cheating member (mandatory)

1. **Goal and weakness.** M3 wants the opening to fail without being caught.
   `--weak no-proof`: members send `d_i` without a proof and the server accepts
   it unchecked.
2. **Weak run** (server and members with `--weak no-proof`):

```powershell
python -m treasury.server --weak no-proof
python -m treasury.member --name M1 --weak no-proof --do open-vault --do quit
python -m treasury.member --name M2 --weak no-proof --do open-vault --do quit
python -m treasury.member --name M3 --weak no-proof --do cheat-vault --do quit
```

3. **Damage.** M3 sends `d_3 * g` instead of `d_3`. Server: `ACCEPTED WITHOUT ANY
   PROOF` for all three, then `VAULT DID NOT OPEN`; nothing says who cheated.
4. **Secure run** (Ctrl+C, restart everything without `--weak`):

```powershell
python -m treasury.server
python -m treasury.member --name M1 --do open-vault --do quit
python -m treasury.member --name M2 --do open-vault --do quit
python -m treasury.member --name M3 --do cheat-vault --do quit
python -m treasury.member --name M4 --do open-vault --do quit
```

   Server: `decryption share from M3 ... proof FAILED: g^z != T1*h_i^e, rejected`,
   then `VAULT OPENED by M1, M2, M4`. The check is `verify_decryption_share` in
   `treasury/opening.py` (`g^z = T_1 * h_i^e` and `c_1^z = T_2 * d_i^e`, with
   `e = H("dec", i, c_1, h_i, d_i, T_1, T_2)`), called from `handle_dec_share`
   in `treasury/vault_ops.py`.

The same works for a vote total: `--do "cheat <vote>"` instead of `cheat-vault`.

## 7. Milestone 3 — private spending vote and attack A7

After the fresh setup of section 3. Server in terminal 1, members in terminal 2.

**Vote.** M1 proposes, all five members vote, three of them decrypt the total:

```powershell
python -m treasury.server
python -m treasury.member --name M1 --do "propose 50 pizza" --do "vote 1 yes" --do quit
python -m treasury.member --name M2 --do "vote 1 no"  --do quit
python -m treasury.member --name M3 --do "vote 1 yes" --do quit
python -m treasury.member --name M4 --do "vote 1 yes" --do quit
python -m treasury.member --name M5 --do "vote 1 no"  --do quit
# the vote closes after the last ballot: C1 = prod c1, C2 = prod c2
python -m treasury.member --name M1 --do "decrypt 1" --do quit
python -m treasury.member --name M3 --do "decrypt 1" --do quit
python -m treasury.member --name M5 --do "decrypt 1" --do quit
# server: vote #1 result: g^T=40 -> T=3 yes of 5 ballots: spend 50 for pizza PASSES
```

| Command | What happens |
|---|---|
| `propose 50 pizza` | signed spending request; the server opens a vote with a new number |
| `vote 1 yes` / `vote 1 no` | one encrypted, signed ballot per member |
| `close 1` | close early, once at least t ballots are in |
| `status 1` | who has voted and, after decryption, the result |
| `decrypt 1` | this member's decryption share for the total, with its proof |

The server's log shows only `c1` and `c2` of each ballot, never a vote.
The request passes if T is at least t (3 in this project).

### Attack A7 — changed ballot (bonus)

1. **Goal and weakness.** Mallory wants a rejected request to pass. With
   `--weak unsigned-ballots` ballots carry no signature. She sits in the middle
   with the proxy of A1, so `--weak unsigned-handshake` is on as well.
2. **Weak run** (M3 goes through Mallory on port 6000):

```powershell
python -m treasury.server --weak unsigned-handshake --weak unsigned-ballots     # terminal 1
python -m treasury.mallory --attack A7 --weak unsigned-ballots                  # terminal 2
# terminal 3: the votes are yes, yes, no, no, no
python -m treasury.member --name M1 --weak unsigned-handshake --weak unsigned-ballots --do "propose 500 party" --do "vote 1 yes" --do quit
python -m treasury.member --name M2 --weak unsigned-handshake --weak unsigned-ballots --do "vote 1 yes" --do quit
python -m treasury.member --name M3 --port 6000 --weak unsigned-handshake --weak unsigned-ballots --do "vote 1 no" --do quit
python -m treasury.member --name M4 --weak unsigned-handshake --weak unsigned-ballots --do "vote 1 no" --do quit
python -m treasury.member --name M5 --weak unsigned-handshake --weak unsigned-ballots --do "vote 1 no" --do quit
foreach ($n in "M1","M2","M4") { python -m treasury.member --name $n --weak unsigned-handshake --do "decrypt 1" --do quit }
```

3. **Damage.** Only two members voted yes, but the server says `T=3 yes ... PASSES`.
   Mallory multiplied `c_2` of M3's ballot by `g` and never learned the vote.
   (Use the number of the new vote if vote 1 already exists.)
4. **Ballots signed again.** Restart the server without `--weak unsigned-ballots`. Keep
   `unsigned-handshake` on, so that Mallory still sits in the middle and only the
   ballot signature can stop her:

```powershell
python -m treasury.server --weak unsigned-handshake
python -m treasury.member --name M1 --weak unsigned-handshake --do "propose 500 party" --do quit
python -m treasury.member --name M3 --port 6000 --weak unsigned-handshake --do "vote 2 no" --do quit
# server: ballot from M3 in vote #2: ... ballot signature FAILED, ballot rejected
```

   The check is `verify_ballot` in `treasury/voting.py`. The outer request
   signature fails too. In the fully secure version (no `--weak` at all) M3
   already refuses Mallory's handshake, as in A1.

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

**Attack recordings** are in `recordings/`. `scripts/demo.ps1` runs A5 or A7
through the four steps and waits for Enter between them. It uses its own keys in
`runtime\demo_<attack>`:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Attack A5
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Attack A7
```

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
  mallory.py         attacks (A1, A7, replayed frame)
  badcert.py         live demo of the certificate refusals
  sharing.py         Milestone 2: Shamir shares, commitments, Lagrange
  opening.py         Milestone 2: decryption shares, proofs, combination
  vault.py           Milestone 2: encrypted vault (ElGamal + HKDF + AES-GCM)
  vault_ops.py       Milestone 2: share check, complaints, threshold opening, A5
  voting.py          Milestone 3: ballot encryption, signatures, tally
  vote_ops.py        Milestone 3: votes over the secure channel, commitments, A7
docs/DESIGN_SHEET.md design sheet
captures/            Wireshark captures with the logs of the same run
tests/               unit tests
```