"""The verifier's side of the trial. It prints sizes, result codes and comparisons, no identifiers.

Usage: piped_trial.py [--elevated]
  without the option both steps run with ordinary rights
  --elevated         the second step runs with administrator rights, after one UAC window. Only COMMAND and piped.exe get these rights.
The files of the ordinary step are in the folder "run", which must not exist before. The second step makes its pipes itself: one for piped.exe,
one for the bytes of the trial. It opens no file of this account.
Linux (WSL) makes the challenges with tpm2_makecredential, without a TPM. Nothing uses the network.
"""
import _winapi
import contextlib
import ctypes
import msvcrt
import os
import re
import struct
import subprocess
import sys
import threading
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives import serialization

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE.parent))
from trial import attributes, bcrypt_rsa, check_claim, make_credential, rsa_area, sized  # noqa: E402

POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
# The whole command that the UAC window starts. It is constant, except for two numbers in place of CLIENT and CREATED: this process, the only
# one that may use the pipe of piped.exe. It uses no network, changes no setting and opens no file of this account.
# Exit codes: 3 no program or a too short one came, 4 the folder is not ours, 5 another program, 10 and the code of piped.exe if it did not finish.
COMMAND = "".join((
    # Only the modules of Windows.
    r"-NoProfile -NonInteractive -Command $ErrorActionPreference='Stop';$env:PSModulePath=$PSHOME+'\Modules';",
    r"Write-Host 'Pyloros: proba TPM trwa. To okno zamknie sie samo.';",
    # A pipe for piped.exe: one instance, the first with its name, closed to the network. This account may only write.
    r"$s=New-Object IO.Pipes.PipeSecurity;$s.SetSecurityDescriptorSddlForm('D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x100082;;;'",
    r"+[Security.Principal.WindowsIdentity]::GetCurrent().User+')');",
    r"$q=New-Object IO.Pipes.NamedPipeServerStream('pyloros-tpm-source-20270101','In',1,'Message','Asynchronous',4096,4096,$s);",
    # It takes one message of this size, and waits twice 20 seconds at most. Only the reviewed bytes get further than this memory,
    # so it does not matter who sent them.
    r"$b=New-Object byte[] 270848;if(!$q.WaitForConnectionAsync().Wait(20000)){exit 3};",
    r"$r=$q.ReadAsync($b,0,$b.Length);if(!$r.Wait(20000) -or $r.Result -ne $b.Length){exit 3};$q.Dispose();",
    r"if([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','') -ne 'F25CAA86FC8CBF9BA9E8D24A8C7C4EB5A404D435B097976638882432B44810CF'){exit 5};",
    # A new folder that only administrators can open. CreateDirectory changes nothing if a folder or a link with this name was there before.
    # Then the type, the owner or the rights differ.
    r"$f=(Split-Path ([Environment]::SystemDirectory))+'\Temp\pyloros-tpm-'+[Guid]::NewGuid().ToString('N');",
    r"$a=New-Object Security.AccessControl.DirectorySecurity;$a.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');",
    r"[void][IO.Directory]::CreateDirectory($f,$a);$m=Get-Item -LiteralPath $f -Force;if($m.Attributes -ne [IO.FileAttributes]::Directory){exit 4};",
    r"$w,$g=$a,$m.GetAccessControl()|%{$_.GetSecurityDescriptorSddlForm('Owner, Access') -replace 'D:PAI','D:P'};if($g -cne $w){exit 4};",
    # The program and the folder are deleted in any case.
    r"$p=$f+'\piped.exe';try{[IO.File]::WriteAllBytes($p,$b);& $p open CLIENT CREATED;$c=$LASTEXITCODE}",
    r"finally{[IO.File]::Delete($p);[IO.Directory]::Delete($f)};if($c){exit (10+$c)}"))
SOURCE = r"\\.\pipe\pyloros-tpm-source-20270101"
PIPE = r"\\.\pipe\pyloros-tpm-trial-20270101"
RIGHT = "the right secret"


def key_name(binding):
    area, _ = sized(binding, 0)
    _, scheme, scheme_hash = rsa_area(area)
    flags = attributes(area)
    good = {"fixedTPM", "fixedParent", "sensitiveDataOrigin", "restricted", "sign"} <= flags and "decrypt" not in flags
    print(f"attestation key: scheme {scheme:#06x}, hash {scheme_hash:#06x}, attributes as required: {good}")
    return bytes.fromhex("000b") + sha256(area).digest()


def challenge(folder, pem, name, target):
    secret = os.urandom(32)
    make_credential(folder, pem, secret, name, target)
    return secret, (folder / target).read_bytes()


def receive(channel):
    def exactly(size):
        data = b""
        while len(data) < size:
            part = channel.read(size - len(data))
            if not part:
                raise EOFError("the second step ended early")
            data += part
        return data
    size, = struct.unpack("<I", exactly(4))
    if size > 8192:
        raise ValueError("a field is too long")
    return exactly(size)


def this_process():
    """Returns the number of this process and the time of its creation. Together they belong to no other process."""
    times = (ctypes.c_uint64 * 4)()
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetProcessTimes.argtypes = [ctypes.c_void_p] * 5
    if not kernel.GetProcessTimes(ctypes.c_void_p(-1), *(ctypes.addressof(times) + 8 * i for i in range(4))):
        raise ctypes.WinError(ctypes.get_last_error())
    return os.getpid(), times[0]


def open_pipe(name, rights, ended):
    """Waits for a pipe of the second step. The rights are those that it gives to this account. It cannot act in our name."""
    while True:
        try:
            return _winapi.CreateFile(name, rights, 0, _winapi.NULL, _winapi.OPEN_EXISTING, 0x100000, _winapi.NULL)
        except FileNotFoundError:
            if ended.wait(0.1):
                raise


def give_program(ended, program):
    """Sends piped.exe as one message. If this does not work, the second step ends with its own code."""
    with contextlib.suppress(OSError):
        pipe = open_pipe(SOURCE, 0x100082, ended)
        try:
            _winapi.WriteFile(pipe, program)
        finally:
            _winapi.CloseHandle(pipe)


def converse(ended, folder, pem, sent, got):
    """Sends the blob and the challenges, and collects what the second step returns."""
    try:
        channel = os.fdopen(msvcrt.open_osfhandle(open_pipe(PIPE, 0x12019B, ended), os.O_RDWR | os.O_BINARY), "r+b", buffering=0)
    except OSError as error:
        got["problem"] = f"no pipe, {type(error).__name__}"
        return
    with channel:
        try:
            for field in ((folder / "key.blob").read_bytes(), sent["challenge"], sent["challenge for another key"]):
                channel.write(struct.pack("<I", len(field)) + field)
            got["own secret"], sent["challenge for its own key"] = challenge(folder, pem, key_name(receive(channel)), "challenge_own.bin")
            channel.write(struct.pack("<I", len(sent["challenge for its own key"])) + sent["challenge for its own key"])
            for name in ("challenge", "challenge for another key", "challenge for its own key", "report"):
                got[name] = receive(channel)
        except (OSError, EOFError, ValueError, struct.error) as error:
            got["problem"] = f"the exchange stopped, {type(error).__name__}"


def result(label, sent, got, secret):
    """Tells a refusal of the TPM from a step that did not take place or did not get the whole challenge."""
    pattern = re.escape(f"{label}: {len(sent.get(label, b''))} bytes, ") + r"(set 0x([0-9a-f]{8}), get 0x([0-9a-f]{8}), \d+ bytes)"
    lines = [found for line in got.get("report", b"").decode("ascii", "replace").splitlines() if (found := re.fullmatch(pattern, line))]
    if secret is None or len(lines) != 1:
        return "NOT TRIED"
    status, answer = (int(lines[0][2], 16), int(lines[0][3], 16)), got[label]
    if status == (0, 0) and answer:
        return RIGHT if answer == secret else "A WRONG ANSWER"
    return "refused, " + lines[0][1] if any(status) and not answer else "THE REPORT AND THE ANSWER DO NOT AGREE"


def main():
    folder = HERE / "run"
    folder.mkdir()
    subprocess.run([str(HERE / "piped.exe"), "create", str(folder)], check=True)
    endorsement = bcrypt_rsa((folder / "ek.pub").read_bytes())
    attestation, _, _ = rsa_area(sized((folder / "binding.bin").read_bytes(), 0)[0])
    name = key_name((folder / "binding.bin").read_bytes())
    pem = endorsement.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    sent, got = {}, {}
    secret, sent["challenge"] = challenge(folder, pem, name, "challenge.bin")
    secret_other, sent["challenge for another key"] = challenge(folder, pem, name[:-1] + bytes([name[-1] ^ 1]), "challenge_other.bin")

    ended = threading.Event()
    conversation = threading.Thread(target=converse, args=(ended, folder, pem, sent, got), daemon=True)
    conversation.start()
    client, created = this_process()
    if "--elevated" in sys.argv:
        threading.Thread(target=give_program, args=(ended, (HERE / "piped.exe").read_bytes()), daemon=True).start()
        started = subprocess.Popen([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command",
                                    "$ErrorActionPreference = 'Stop'; exit (Start-Process -Wait -PassThru -Verb RunAs "
                                    f"-FilePath '{POWERSHELL}' -ArgumentList $env:TRIAL_ARGUMENTS).ExitCode"],
                                   env={**os.environ, "TRIAL_ARGUMENTS": COMMAND.replace("CLIENT CREATED", f"{client:d} {created:d}")})
    else:
        started = subprocess.Popen([str(HERE / "piped.exe"), "open", str(client), str(created)])
    code = started.wait(300)
    ended.set()
    conversation.join(5)

    print(f"--- ordinary step\n{(folder / 'report.txt').read_text()}--- second step\n{got.get('report', b'no report').decode('ascii', 'replace')}")
    print("--- RESULT")
    print("the second step:", "done" if code == 0 else f"FAILED with code {code} (1 also if the UAC window was refused)", got.get("problem", ""))
    answers = [result("challenge", sent, got, secret), result("challenge for another key", sent, got, secret_other),
               result("challenge for its own key", sent, got, got.get("own secret"))]
    print("key from the ordinary program, its challenge:", answers[0])
    print("the same key, a challenge for another key:   ", answers[1])
    print("key that the second step made itself:        ", answers[2])
    check_claim(folder, attestation)
    passed = code == 0 and answers[0] == answers[2] == RIGHT and answers[1].startswith("refused, ")
    print("TRIAL:", "PASS" if passed else "NOT PASSED")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
