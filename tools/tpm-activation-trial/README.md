# Local trial: does the TPM open a challenge for the attestation key?

This is not a part of Pyloros and is not meant to be merged. It answers one question for 1.7.0 (#175): can Windows open a challenge
(`TPM2_ActivateCredential`) for an attestation key that an ordinary program made, if only a small step has administrator rights?

- `tpm-activate/piped/piped.cpp` is the program for both steps. Build it with `build.cmd` (MSVC), then run `pin.py`.
- `tpm-activate/piped/piped_trial.py` is the verifier. Linux (WSL) makes the challenges with `tpm2_makecredential`, without a TPM.
  `COMMAND` in it is the whole command that the UAC window starts.
- `tpm-activate/piped/test_piped.py <group>` tests everything that can be tested without UAC.
- `tpm-probe/env.sh` sets the paths of `tpm2-tools` in WSL.

All keys are temporary and get no name, so Windows stores none. Nothing uses the network. Only sizes, result codes and comparisons are printed.

Result with ordinary rights on one computer with an Intel TPM: reading the endorsement key, making the attestation key, moving it to another
process as an opaque blob and certifying a P-256 key work. Opening the challenge fails with `0x80280084`. The result with administrator
rights is open.
