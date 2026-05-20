# TOTP Implementation

HOTP(K, C) = Truncate(HMAC-SHA-1(K, C))

where Truncate is a function that can convert an HMAC-SHA-1
to HOTP value
K -> Shared secret
T -> time step value

## Algorithm Requirements

1. The prover -> MUST know the current unix time
2. Prover and verifier -> MUST share the same secret
3. MUST use HOTP as the building block
4. Prover and verifier -> MUST use the same time-step value
5. There must be a shared secret key for each prover
6. Keys should be randomly generated

## TOTP Algorithm

Variant of HOTP(HMAC based One Time Password) base on a representation
of the counter(C) as a time factor

TOTP = HOTP(K, T)
Where:
    T: int -> number of time steps between the initial counter time(T0)
                and the current Unix Time (T = (Current Unix Time - T0) / X)
    X: int -> default value in seconds (30 secs)
