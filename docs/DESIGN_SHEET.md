# Treasury Project: design sheet

**GROUP** = `16007157-16007169-16007389`

**REPORT** : https://docs.google.com/document/d/1WJiTCnH7C4quxV0QWlarkBSPK-9eARk3315pTemzNr4/edit?usp=sharing

| Member | Student ID | Built |
|---|---|---|
| Jana Omara | 16007169 | Milestone 1, attack A1 |
| Eyad Elmoataz | 16007389 | Milestone 2, attack A5 |
| Abdelrahman Rushdy | 16007157 | Milestone 3, bonus attack A7 |

Parameters: p = 2048-bit prime of RFC 3526 group 14, q = (p-1)/2, g = 4; P-256 for ECDSA and ECDH; t = 3, n = 5 (command-line parameters).
Exponents are mod q, group elements mod p. A received element u is accepted only if 1 < u < p and u^q mod p = 1.
H(label, ...) = SHA-256 of the JSON list ["ICS505", GROUP, label, ...], mod q.

## 1. Every value in the system

| Value | Chosen by | Known by | Created | Secret? |
|---|---|---|---|---|
| GROUP, p, q, g | the student IDs; RFC 3526 | everyone | before setup | public |
| Founder signing key | founder | founder | setup | secret |
| `founder.pub` | founder | everyone | setup | public |
| P-256 key of server / Mi | its owner | its owner | setup | private key secret, public key public |
| Certificates | founder signs | everyone | setup | public |
| x, y (ephemeral ECDH) | member, server | its owner | each connection, then erased | secret |
| X = xP, Y = yP | member, server | everyone | each connection | public |
| Handshake signatures | member, server | both sides | each connection | public |
| ECDH shared secret xyP | member and server together | that member and the server | each connection | secret |
| Two AES-256 channel keys | derived (ECDH + HKDF) | that member and the server | each connection | secret |
| Frame nonce counter | both sides count from 0 | everyone | each frame | public |
| x_M (login secret) | member | that member | registration | secret |
| X_M = g^x_M | member | member, server | registration | public value |
| k (login) | member | that member | each login, then erased | secret |
| R, z | member | member, server | each login | sent in the channel; reveal nothing about x_M |
| e (interactive), N | server | member, server | each login | not secret |
| seq | member counts up | member, server | each request | not secret |
| Request signature | member | member, server | each request | not secret |
| Ledger of accepted requests | server | server | each accepted request | server data |
| s, a_1, a_2 | founder | nobody after setup | setup, then erased | secret |
| Share s_i = f(i) | founder computes | member Mi | setup | secret |
| C_0, C_1, C_2 and h = C_0 | founder | everyone | setup | public |
| h_i (verification key) | computed from the C_j | everyone | when needed | public |
| u, m = g^u, r (vault) | founder | server learns m at opening | setup, then erased | secret |
| c_1, c_2, encrypted file | founder | everyone | setup | public |
| Vault file key | HKDF of m | server, at opening | setup, again at opening | secret |
| w (proof) | member | that member | each decryption share | secret |
| d_i, T_1, T_2, z | member | member, server | each decryption share | not secret |
| D = c_1^s | server combines | server | each opening | not a key; opens one ciphertext only |
| Lagrange coefficients lambda_i | computed from the member numbers | everyone | each opening | public |
| Vote number j | server | everyone | each spending request | public |
| Vote v and its r | member | that member | each ballot | secret |
| Ballot (c_1, c_2) and signature | member | member, server | each ballot | not secret; hides v |
| (C_1, C_2) | server multiplies | server, members | when a vote closes | not secret |
| T (number of yes votes) | result | server, members | after decryption | public result |

## 2. Message flow

**Milestone 1: channel, login, requests**

```text
M -> S   cert_M, X
S -> M   cert_S, Y, Sign_S("hs-server", GROUP, name, X, Y)
M -> S   Sign_M("hs-member", GROUP, name, X, Y)
         keys = HKDF(ECDH, "ICS505|GROUP|channel|" + SHA256("hs", GROUP, name, X, Y))
         from here every frame = counter nonce + AES-256-GCM ciphertext
M -> S   X_M                                             (registration, once)
M -> S   R = g^k      S -> M  e      M -> S  z = k + e*x_M     check g^z = R*X_M^e
S -> M   N            M -> S  R, z   with e = H("login", name, X_M, R, N)
M -> S   op, seq, body, Sign_M("request", GROUP, name, seq, op, body)
```

**Milestone 2: treasury key**

```text
Founder      s, a_1, a_2 -> share s_i to Mi (own file); signed C_0, C_1, C_2 and
             (c_1, c_2, encrypted file) uploaded; then erases s, a_1, a_2, u, r
M -> S       get-commitments     S -> M  signed C_j     M checks g^s_i = h_i
M -> S       complaint                                  (only if the check fails)
M -> S       open-request                               (signed)
Mi -> S      d_i = c_1^s_i, T_1 = g^w, T_2 = c_1^w, z = w + e*s_i
Server       checks g^z = T_1*h_i^e and c_1^z = T_2*d_i^e
             D = prod d_i^lambda_i, m = c_2/D, file key = HKDF(m), decrypts the file
```

**Milestone 3: vote**

```text
M -> S       propose-vote amount, reason                S opens vote number j
Mi -> S      c_1 = g^r, c_2 = g^v*h^r, Sign_Mi("ballot", GROUP, name, j, c_1, c_2)
Server       one ballot per member; C_1 = prod c_1, C_2 = prod c_2
Mi -> S      decryption share for C_1 with proof        (as in Milestone 2)
Server       g^T = C_2/D; tries T = 0..n; passes if T >= t
```

## 3. Attacks

| Attack | Mallory's goal | Weakness | Fix |
|---|---|---|---|
| A1 | read everything between M1 and the server | nobody signs the handshake | both sides sign X and Y; M1 rejects a missing or wrong server signature |
| A5 | M3 makes the opening fail without being caught | decryption shares without a proof | equality-of-discrete-logs proof with every d_i; M3's share is rejected |
| A7 (bonus) | add a yes vote without decrypting | ballots are not signed, so c_2 can be multiplied by g | ECDSA signature on the ballot; the changed ballot is rejected |

## 4. Implementation notes

- **Signatures:** ECDSA P-256 with SHA-256 over canonical JSON (sorted keys, no spaces), sent as hex of the DER encoding.
- **Channel:** HKDF-SHA256 without salt gives 64 bytes, one 32-byte key per direction. The nonce is a 12-byte big-endian counter; a wrong counter or a failed tag closes the connection.
- **Login:** e and N are random 128-bit values. The server accepts each N once and keeps the first X_M of each member.
- **Requests:** the server accepts a request only if its signature is valid and seq is larger than the member's last seq.
- **Shares:** the founder writes s_i to `runtime/data/Mi/Mi.share`, which only Mi reads. This stands for handing it over in person.
- **Commitments:** the founder signs ["commitments", GROUP, t, n, [C_0, ...]]. Members get them from the server and check the signature themselves.
- **Vault:** file key = HKDF-SHA256(m, info "ICS505|GROUP|vault-key"); AES-256-GCM with a random nonce and associated data ["vault", GROUP, c_1, c_2].
- **Decryption proof:** e = H("dec", i, c_1, h_i, d_i, T_1, T_2). Each member counts once per opening. The server only computes D = c_1^s, never s.

## 5. Known limits

- A member can encrypt v = 5 and is not caught. A zero-knowledge proof that the ballot encrypts 0 or 1 (an OR proof) would stop it.
- The founder could keep a copy of s. Distributed key generation, where every member contributes a part of s, would remove that trust.
