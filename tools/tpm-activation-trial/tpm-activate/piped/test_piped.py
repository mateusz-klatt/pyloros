"""Tests the trial without UAC: test_piped.py <group>. Each group has its own folder and its own names of the pipes, of the same length.
Apart from these names, only the owner, the rights and the place of the folder in COMMAND are changed for these tests."""
import _winapi, contextlib, ctypes, io, os, shutil, struct, subprocess, sys, time, zlib
from hashlib import sha256
from pathlib import Path
here, group = Path(__file__).resolve().parent, sys.argv[1]
sys.path.insert(0, str(here))
import piped_trial
real_popen, place, number = subprocess.Popen, here / f"test-{group}", f"{zlib.crc32(group.encode()) % 10**8:08d}"
binary, old, new = (here / "piped.exe").read_bytes(), *(f"pyloros-tpm-trial-{n}".encode("utf-16le") for n in ("20270101", number))
assert binary.count(old) == 1
tested = binary.replace(old, new)
piped_trial.PIPE, piped_trial.SOURCE = (name.replace("20270101", number) for name in (piped_trial.PIPE, piped_trial.SOURCE))
shutil.rmtree(place, ignore_errors=True); place.mkdir(); program = place / "piped.exe"; program.write_bytes(tested)
ME = [str(n) for n in piped_trial.this_process()]
OPEN = [str(program), "open", *ME]

def changed(text, *pairs):
    for old, new in pairs:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text
USER = "'+[Security.Principal.WindowsIdentity]::GetCurrent().User+'"
REAL = changed(piped_trial.COMMAND, ("tpm-source-20270101", f"tpm-source-{number}"), (sha256(binary).hexdigest().upper(), sha256(tested).hexdigest().upper()),
               ("CLIENT CREATED", " ".join(ME)), (r"(Split-Path ([Environment]::SystemDirectory))+'\Temp" + "\\", f"'{place}\\"))
ORDINARY = changed(REAL, ("'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'", f"'O:{USER}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{USER})'"))
FIXED = changed(ORDINARY, ("[Guid]::NewGuid().ToString('N')", "'fixed'"))

def left():
    return sorted(p.name for p in place.iterdir() if p.name.startswith("pyloros-tpm-"))
def check(label, good, detail=""):
    print("ok  " if good else "FAIL", f"{group}: {label}", detail)
def launch(text):
    return real_popen(f'"{piped_trial.POWERSHELL}" {text}', stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def client(name=None, rights=0x12019B):
    for _ in range(200):
        try: return _winapi.CreateFile(name or piped_trial.PIPE, rights, 0, _winapi.NULL, 3, 0x100000, _winapi.NULL)
        except FileNotFoundError: time.sleep(0.05)
    raise SystemExit("no pipe")
def remote(name):
    """The name of this computer in the network: what another computer would see."""
    try: _winapi.CloseHandle(client(name.replace("\\\\.\\", "\\\\127.0.0.1\\"))); return "connected"
    except OSError as error: return f"error {error.winerror}"
def script_case(label, expected, text, block=tested, remains=(), then=None, limit=30):
    """Runs the command of the UAC window with ordinary rights. The block is what it gets in place of piped.exe: None, nobody comes; empty, no message."""
    started, begin = launch(text), time.monotonic()
    pipe = None if block is None else client(piped_trial.SOURCE, 0x100082)
    if block:
        with contextlib.suppress(OSError): _winapi.WriteFile(pipe, block)
    if then: then()
    code = started.wait(limit)
    if pipe: _winapi.CloseHandle(pipe)
    check(label, code == expected and left() == list(remains), f"exit {code} after {time.monotonic() - begin:.1f} s, left {left()}")
def hostile(label, expected, *parts, close=False, limit=20):
    """Plays a broken or hostile ordinary program against the real second step."""
    started, begin = real_popen(OPEN), time.monotonic()
    pipe = client()
    for part in parts: _winapi.WriteFile(pipe, part)
    if close: _winapi.CloseHandle(pipe)
    code = started.wait(limit)
    if not close: _winapi.CloseHandle(pipe)
    check(label, code == expected, f"exit {code} after {time.monotonic() - begin:.1f} s")
def driver(label, step, expected, *lines):
    """Runs the whole driver with another second step."""
    home = place / "home"; shutil.rmtree(home, ignore_errors=True); home.mkdir(); (home / "piped.exe").write_bytes(tested)
    piped_trial.HERE = home
    piped_trial.subprocess.Popen = lambda c, **rest: step(home, c, rest) if "RunAs" in " ".join(map(str, c)) else real_popen(c, **rest)
    sys.argv, out = ["piped_trial.py", "--elevated"], io.StringIO()
    with contextlib.redirect_stdout(out): code = piped_trial.main()
    piped_trial.subprocess.Popen = real_popen
    missing = [line for line in lines if line not in out.getvalue()]
    check(label, code == expected and not missing and not left(), f"returns {code}, missing {missing}, left {left()}")
def rights_of(pipe):
    advapi, descriptor, text = ctypes.WinDLL("advapi32"), ctypes.c_void_p(), ctypes.c_wchar_p()
    advapi.GetSecurityInfo.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32] + [ctypes.c_void_p] * 4 + [ctypes.POINTER(ctypes.c_void_p)]
    assert advapi.GetSecurityInfo(pipe, 6, 4 | 16, None, None, None, None, ctypes.byref(descriptor)) == 0
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 4 | 16, ctypes.byref(text), None)
    sid = subprocess.run(["whoami.exe", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, errors="replace").stdout.strip().split('"')[-2]
    return text.value, text.value.replace(sid, "ME").replace("S:AI(", "S:(")  # AI is only a mark of inheritance

if group == "source":
    script_case("another program", 5, ORDINARY, tested[:-1] + bytes([tested[-1] ^ 1]))
    script_case("shorter program", 3, ORDINARY, tested[:-1])
    script_case("longer message, only the reviewed part is used", 14, ORDINARY, tested + b"more", then=lambda: _winapi.CloseHandle(client()))
    squatter = _winapi.CreateNamedPipe(piped_trial.SOURCE, 1, 0, 2, 4096, 4096, 0, _winapi.NULL)
    script_case("another program has the name of the first pipe", 1, ORDINARY, None); _winapi.CloseHandle(squatter)
    squatter = _winapi.CreateNamedPipe(piped_trial.PIPE, 3, 0, 2, 4096, 4096, 0, _winapi.NULL)
    script_case("another program has the name of the second pipe", 13, ORDINARY); _winapi.CloseHandle(squatter)
    seen = []
    def look():
        pipe = client(piped_trial.SOURCE, 0x120082); seen.append(rights_of(pipe)[1]); _winapi.CloseHandle(pipe)
    readable = changed(ORDINARY, ("0x100082", "0x120082"))  # only to read the rights back
    started = launch(readable); time.sleep(0.1)
    for _ in range(200):
        if os.path.exists(piped_trial.SOURCE): break
    look(); started.wait(30); check("rights of the first pipe", seen[0].startswith("D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120082;;;ME)"), seen[0])
elif group == "folder":
    (place / "pyloros-tpm-fixed").mkdir(); script_case("folder of another program", 4, FIXED, remains=["pyloros-tpm-fixed"]); (place / "pyloros-tpm-fixed").rmdir()
    (place / "target").mkdir(); subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(place / "pyloros-tpm-fixed"), str(place / "target")], check=True, capture_output=True)
    script_case("link in place of the folder", 4, FIXED, remains=["pyloros-tpm-fixed"]); check("the link target is untouched", not list((place / "target").iterdir())); (place / "pyloros-tpm-fixed").rmdir()
    script_case("the real owner and rights, but ordinary rights", 1, REAL)
elif group == "remote":
    started = launch(ORDINARY)
    while not any(name == piped_trial.SOURCE.rsplit("\\", 1)[1] for name in os.listdir("\\\\.\\pipe\\")): time.sleep(0.05)
    check("the first pipe under the network name", remote(piped_trial.SOURCE).startswith("error"), remote(piped_trial.SOURCE)); started.kill(); started.wait()
    started = real_popen(OPEN); time.sleep(0.5)
    check("the second pipe under the network name", remote(piped_trial.PIPE).startswith("error"), remote(piped_trial.PIPE)); started.kill(); started.wait()
    open_to_all = _winapi.CreateNamedPipe(piped_trial.PIPE, 3, 0, 1, 4096, 4096, 0, _winapi.NULL)
    print("     for comparison, a pipe without these limits:", remote(piped_trial.PIPE)); _winapi.CloseHandle(open_to_all)
elif group == "nosource": script_case("nobody sends the program", 3, ORDINARY, None)
elif group == "silent": script_case("connected, but no program comes", 3, ORDINARY, b"", limit=60)
elif group == "frames":
    hostile("field of 4 GB", 4, b"\xff\xff\xff\xff" + b"A" * 5000)
    hostile("field of 4097 bytes", 4, struct.pack("<I", 4097) + b"A" * 4097)
    hostile("empty field", 4, b"\0\0\0\0")
    hostile("empty second field", 4, struct.pack("<I", 3) + b"abc", b"\0\0\0\0")
    hostile("pipe closed at once", 4, close=True)
    hostile("pipe closed in a field", 4, struct.pack("<I", 100) + b"A" * 50, close=True)
    hostile("blob that is no key", 6, *(struct.pack("<I", 4) + b"none",) * 3)
    started = real_popen(OPEN); pipe = client(); real, shown = rights_of(pipe)
    check("rights of the second pipe", shown == "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;ME)S:(ML;;NW;;;ME)", shown)
    _winapi.CloseHandle(pipe); check("closed after that", started.wait(20) == 4)
    # With the same rights but two allowed instances: this account must not be able to add the second one.
    kernel, advapi = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32")
    kernel.CreateNamedPipeW.restype, kernel.CreateNamedPipeW.argtypes = ctypes.c_void_p, [ctypes.c_wchar_p] + [ctypes.c_uint32] * 6 + [ctypes.c_void_p]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    def instances(rights):
        made = ctypes.c_void_p(); assert advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(rights, 1, ctypes.byref(made), None)
        first = kernel.CreateNamedPipeW(piped_trial.PIPE, 3 | 0x80000, 8, 2, 4096, 4096, 0, (ctypes.c_uint64 * 3)(24, made.value, 0)); assert first != ctypes.c_void_p(-1).value
        second = kernel.CreateNamedPipeW(piped_trial.PIPE, 3, 8, 2, 4096, 4096, 0, None); error = ctypes.get_last_error()
        for handle in (first, second):
            if handle != ctypes.c_void_p(-1).value: _winapi.CloseHandle(handle)
        return "added" if second != ctypes.c_void_p(-1).value else f"error {error}"
    check("another instance with these rights", instances(real) == "error 5", instances(real))
    check("another instance if the account had all rights", instances(real.replace("0x12019b", "FA")) == "added")
elif group == "client":
    started = real_popen(OPEN)
    stranger = real_popen([sys.executable, "-c", f"import _winapi, time; time.sleep(0.5); h = _winapi.CreateFile(r'{piped_trial.PIPE}', 0x12019B, 0, 0, 3, 0x100000, 0); time.sleep(2)"])
    check("another process of the same account", started.wait(20) == 8); stranger.wait(20)
    check("the number of the process with another creation time", subprocess.run([*OPEN[:3], str(int(ME[1]) + 1)]).returncode == 8)
    check("no such process", subprocess.run([*OPEN[:2], "4294967292", ME[1]]).returncode == 8)
    # The chosen client connects, gives its connection to another process, and ends.
    out = place / "client.txt"
    ending = real_popen([sys._base_executable, "-I", "-c", f'''
import _winapi, os, subprocess, sys, time
sys.path[:0] = [r"{here}", r"{Path(sys.prefix) / "Lib" / "site-packages"}"]
import piped_trial
open(r"{out}.tmp", "w").write("%d %d" % piped_trial.this_process()); os.replace(r"{out}.tmp", r"{out}")
while True:
    try: pipe = _winapi.CreateFile(r"{piped_trial.PIPE}", 0x12019B, 0, 0, 3, 0x100000, 0); break
    except FileNotFoundError: time.sleep(0.02)
os.set_handle_inheritable(pipe, True)
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(6)"], close_fds=False)
time.sleep(1)
'''])
    while not out.exists() and ending.poll() is None: time.sleep(0.05)
    started = real_popen([*OPEN[:2], *out.read_text().split()])
    ending.wait(20); begin = time.monotonic(); code = started.wait(20); after = time.monotonic() - begin
    check("the chosen client ended, its connection lives on", code == 9 and after < 1, f"exit {code} after {after:.1f} s")
elif group == "alone":
    begin = time.monotonic(); code = subprocess.run(OPEN).returncode
    check("nobody connects", code == 7, f"exit {code} after {time.monotonic() - begin:.1f} s")
elif group == "stall":
    hostile("the other side sends nothing", 7, limit=90)
elif group == "stallend":
    hold = []
    script_case("time limit under the command, nothing left", 17, ORDINARY, then=lambda: hold.append(client()), limit=90); _winapi.CloseHandle(hold[0])
elif group == "whole":
    refusal = "refused, set 0x00000000, get 0x80280084, 0 bytes"
    def shell(home, c, rest):  # the real way through the shell, only without other rights
        return real_popen([part.replace("-Verb RunAs", "-Verb Open -WindowStyle Hidden") for part in c], env={**rest["env"], "TRIAL_ARGUMENTS": ORDINARY})
    driver("whole trial, the command with ordinary rights", shell, 1, "the second step: done", f"its challenge: {refusal}", f"for another key:    {refusal}", f"made itself:         {refusal}", "TRIAL: NOT PASSED")
    driver("UAC refused", lambda *_: real_popen([sys.executable, "-c", "raise SystemExit(1)"]), 1, "FAILED with code 1", "its challenge: NOT TRIED", "for another key:    NOT TRIED", "made itself:         NOT TRIED", "TRIAL: NOT PASSED")
    check("length of the command", len(piped_trial.COMMAND) < 2000, f"{len(piped_trial.COMMAND)} characters")
else:
    SERVER = """
import _winapi, msvcrt, os, struct, sys, time
from pathlib import Path
home, kind = Path(sys.argv[1]), sys.argv[2]
handle = _winapi.CreateNamedPipe(r'%s', 3, 0, 1, 65536, 65536, 0, 0)
try: _winapi.ConnectNamedPipe(handle)
except OSError: pass
with os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY), 'r+b', buffering=0) as pipe:
    def get():
        size, = struct.unpack('<I', pipe.read(4)); data = b''
        while len(data) < size: data += pipe.read(size - len(data))
        return data
    def put(data): pipe.write(struct.pack('<I', len(data)) + data)
    get(); get(); get(); put((home / 'run' / 'binding.bin').read_bytes()); get()
    good = bytes(range(32)); wrong = good[:-1] + b'x'
    put(wrong if kind == 'one wrong' else good); put(good if kind == 'all opened' else b''); put(good)
    refused = {'all opened': 'get 0x00000000, 32', 'no answer, no error': 'get 0x00000000, 0'}.get(kind, 'get 0x8028009f, 0')
    size = 5 if kind == 'short input' else 328
    put(f'challenge: {size} bytes, set 0x00000000, get 0x00000000, 32 bytes\\nchallenge for another key: 328 bytes, set 0x00000000, {refused} bytes\\nchallenge for its own key: 328 bytes, set 0x00000000, get 0x00000000, 32 bytes\\n'.encode())
    time.sleep(1)
sys.exit(16 if kind == 'late failure' else 0)
""" % piped_trial.PIPE
    piped_trial.os = type("Os", (), {**{n: getattr(os, n) for n in dir(os) if not n.startswith("__")}, "urandom": staticmethod(lambda size: bytes(range(size)))})
    for kind, code, line in (("right answers", 0, "TRIAL: PASS"), ("one wrong", 1, "its challenge: A WRONG ANSWER"), ("all opened", 1, "for another key:    the right secret"),
                             ("short input", 1, "its challenge: NOT TRIED"), ("late failure", 1, "TRIAL: NOT PASSED"),
                             ("no answer, no error", 1, "for another key:    THE REPORT AND THE ANSWER DO NOT AGREE")):
        driver(kind, lambda home, *_: real_popen([sys.executable, "-c", SERVER, str(home), kind]), code, line)
shutil.rmtree(place)
