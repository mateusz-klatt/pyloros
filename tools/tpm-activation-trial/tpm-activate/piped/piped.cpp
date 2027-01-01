// One local trial: an ordinary program makes the attestation key, and a small step with administrator rights opens the challenge for it.
//
//   piped.exe create <folder>
//       Ordinary rights. Writes the public endorsement key and its certificates, a new attestation key (public part, name and a blob
//       that only this TPM can use), and a statement of this key about a new P-256 key.
//   piped.exe open <process id> <creation time>
//       Only this one process may use the pipe, and this program ends when that process ends. This does not protect from code that
//       the same account puts into that process.
//       Makes a pipe, gets the blob and the challenges through it, lets the TPM open them, and returns the answers through the pipe.
//       Then it does the same for an attestation key of its own. It opens no file, and nothing from the pipe is a path.
//       The blob and the challenges come from an ordinary program and go to the TPM provider of Windows as they are.
//
// Temporary keys only: no key gets a name, so Windows stores none. Nothing uses the network. The report has sizes and result codes only.
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <sddl.h>
#include <wincrypt.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

using Bytes = std::vector<BYTE>;

static const wchar_t PIPE[] = L"\\\\.\\pipe\\pyloros-tpm-trial-20270101";
static std::wstring folder;
static std::string report;
static HANDLE channel = INVALID_HANDLE_VALUE;
static std::atomic<bool> connected{false};

// Exit codes.
enum { DONE = 0, NO_PROVIDER = 1, WRONG_USE = 2, NO_PIPE = 3, BAD_EXCHANGE = 4, CREATE_FAILED = 5, IMPORT_FAILED = 6, TOO_LATE = 7, OTHER_CLIENT = 8, CLIENT_ENDED = 9 };

template <typename... Values> static void say(const char* format, Values... values)
{
    char line[512];
    snprintf(line, sizeof(line), format, values...);
    report += line;
}

static void save(const std::wstring& name, const Bytes& data)
{
    std::ofstream file(folder + L"\\" + name, std::ios::binary);
    file.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

static bool send(const void* data, size_t size)
{
    const DWORD length = static_cast<DWORD>(size);
    Bytes all(sizeof(length) + size);
    memcpy(all.data(), &length, sizeof(length));
    if (size != 0)
        memcpy(all.data() + sizeof(length), data, size);
    DWORD done = 0;
    return WriteFile(channel, all.data(), static_cast<DWORD>(all.size()), &done, nullptr) && done == all.size();
}

static bool read_exactly(void* data, DWORD size)
{
    for (DWORD done = 0; size != 0; size -= done, data = static_cast<BYTE*>(data) + done)
        if (!ReadFile(channel, data, size, &done, nullptr) || done == 0)
            return false;
    return true;
}

// The size in four bytes, from 1 to 4096, then the data. Anything else ends the trial.
static bool receive(Bytes& data)
{
    DWORD size = 0;
    if (!read_exactly(&size, sizeof(size)) || size == 0 || size > 4096)
        return false;
    data.resize(size);
    return read_exactly(data.data(), size);
}

// The one process that may use the pipe. While this handle is open, no other process can get its number.
static HANDLE client = nullptr;
static DWORD client_id = 0;

static bool choose_client(const char* id, const char* created)
{
    client_id = strtoul(id, nullptr, 10);
    client = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, client_id);
    FILETIME start{}, unused[3];
    return client != nullptr && GetProcessTimes(client, &start, &unused[0], &unused[1], &unused[2])
        && (static_cast<ULONGLONG>(start.dwHighDateTime) << 32 | start.dwLowDateTime) == strtoull(created, nullptr, 10);
}

// Before every operation of the TPM: none begins after the end of the client.
static void require_client()
{
    if (WaitForSingleObject(client, 0) != WAIT_TIMEOUT)
        ExitProcess(CLIENT_ENDED);
}

// Ends this process as soon as the client ends, or after 20 seconds without a connection, or 40 seconds later, whatever it waits for.
static DWORD WINAPI watch(void*)
{
    DWORD state = WaitForSingleObject(client, 20'000);
    if (state == WAIT_TIMEOUT && connected)
        state = WaitForSingleObject(client, 40'000);
    TerminateProcess(GetCurrentProcess(), state == WAIT_TIMEOUT ? TOO_LATE : CLIENT_ENDED);
    return 0;
}

static std::wstring account()
{
    HANDLE token = nullptr;
    BYTE user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size = 0;
    wchar_t* text = nullptr;
    std::wstring sid;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        if (GetTokenInformation(token, TokenUser, user, sizeof(user), &size) && ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user)->User.Sid, &text)) {
            sid = text;
            LocalFree(text);
        }
        CloseHandle(token);
    }
    return sid;
}

// Makes the pipe and waits for the ordinary program. There is one instance, only for this computer, and it must be the first with its name.
// The system and administrators have all rights. This account may read and write, but 0x12019b has no right to make another instance.
static bool serve()
{
    const std::wstring sid = account(), rights = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;" + sid + L")S:(ML;;NW;;;ME)";
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, FALSE};
    if (sid.empty() || !ConvertStringSecurityDescriptorToSecurityDescriptorW(rights.c_str(), SDDL_REVISION_1, &attributes.lpSecurityDescriptor, nullptr))
        return false;
    channel = CreateNamedPipeW(PIPE, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 65536, 65536, 0, &attributes);
    LocalFree(attributes.lpSecurityDescriptor);
    connected = channel != INVALID_HANDLE_VALUE && (ConnectNamedPipe(channel, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED);
    return connected;
}

static Bytes property(const char* label, NCRYPT_HANDLE handle, const wchar_t* name)
{
    Bytes value(8192);
    DWORD size = 0;
    const SECURITY_STATUS status = NCryptGetProperty(handle, name, value.data(), static_cast<DWORD>(value.size()), &size, 0);
    value.resize(status == ERROR_SUCCESS ? size : 0);
    say("%s: 0x%08lx, %zu bytes\n", label, status, value.size());
    return value;
}

static void certificates(NCRYPT_PROV_HANDLE provider, const wchar_t* name)
{
    HCERTSTORE store = nullptr;
    DWORD size = 0;
    const SECURITY_STATUS status = NCryptGetProperty(provider, name, reinterpret_cast<BYTE*>(&store), sizeof(store), &size, 0);
    int count = 0;
    if (status == ERROR_SUCCESS && store != nullptr) {
        for (PCCERT_CONTEXT one = nullptr; (one = CertEnumCertificatesInStore(store, one)) != nullptr; ++count)
            save(name + (L"_" + std::to_wstring(count)) + L".cer", Bytes(one->pbCertEncoded, one->pbCertEncoded + one->cbCertEncoded));
        CertCloseStore(store, 0);
    }
    say("%ls: 0x%08lx, %d certificates\n", name, status, count);
}

// An RSA 2048 key that can only sign statements of the TPM, with SHA-256.
static NCRYPT_KEY_HANDLE attestation_key(NCRYPT_PROV_HANDLE provider)
{
    NCRYPT_KEY_HANDLE key = 0;
    DWORD bits = 2048, usage = NCRYPT_PCP_IDENTITY_KEY, sha256 = 0x000B;
    SECURITY_STATUS status = NCryptCreatePersistedKey(provider, &key, BCRYPT_RSA_ALGORITHM, nullptr, 0, 0); // no name: not stored
    if (status == ERROR_SUCCESS)
        status = NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<BYTE*>(&bits), sizeof(bits), 0);
    if (status == ERROR_SUCCESS)
        status = NCryptSetProperty(key, NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY, reinterpret_cast<BYTE*>(&usage), sizeof(usage), 0);
    if (status == ERROR_SUCCESS)
        status = NCryptSetProperty(key, NCRYPT_PCP_RSA_SCHEME_HASH_ALG_PROPERTY, reinterpret_cast<BYTE*>(&sha256), sizeof(sha256), 0);
    if (status == ERROR_SUCCESS)
        status = NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG);
    say("new attestation key: 0x%08lx\n", status);
    return status == ERROR_SUCCESS ? key : 0;
}

static Bytes open_challenge(NCRYPT_KEY_HANDLE key, const char* label, Bytes& challenge)
{
    require_client();
    if (key == 0) {
        say("%s: NO KEY\n", label);
        return {};
    }
    Bytes answer(256);
    DWORD size = 0;
    const SECURITY_STATUS put = NCryptSetProperty(key, NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY, challenge.data(), static_cast<DWORD>(challenge.size()), 0);
    SECURITY_STATUS got = put;
    if (put == ERROR_SUCCESS)
        got = NCryptGetProperty(key, NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY, answer.data(), static_cast<DWORD>(answer.size()), &size, 0);
    answer.resize(got == ERROR_SUCCESS ? size : 0);
    say("%s: %zu bytes, set 0x%08lx, get 0x%08lx, %zu bytes\n", label, challenge.size(), put, got, answer.size());
    return answer;
}

static int create(NCRYPT_PROV_HANDLE provider)
{
    save(L"ek.pub", property("PCP_EKPUB", provider, NCRYPT_PCP_EKPUB_PROPERTY));
    for (const wchar_t* name : {NCRYPT_PCP_RSA_EKNVCERT_PROPERTY, NCRYPT_PCP_INTERMEDIATE_CA_EKCERT_PROPERTY})
        certificates(provider, name);
    const NCRYPT_KEY_HANDLE key = attestation_key(provider);
    if (!key)
        return CREATE_FAILED;
    save(L"binding.bin", property("PCP_TPM12_IDBINDING", key, NCRYPT_PCP_TPM12_IDBINDING_PROPERTY));
    Bytes blob(8192);
    DWORD size = 0;
    SECURITY_STATUS status = NCryptExportKey(key, 0, BCRYPT_OPAQUE_KEY_BLOB, nullptr, blob.data(), static_cast<DWORD>(blob.size()), &size, 0);
    blob.resize(status == ERROR_SUCCESS ? size : 0);
    say("blob of the key, usable only in this TPM: 0x%08lx, %zu bytes\n", status, blob.size());
    save(L"key.blob", blob);

    NCRYPT_KEY_HANDLE subject = 0;
    status = NCryptCreatePersistedKey(provider, &subject, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0, 0);
    if (status == ERROR_SUCCESS)
        status = NCryptFinalizeKey(subject, NCRYPT_SILENT_FLAG);
    Bytes nonce(32), claim(16384);
    BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    save(L"nonce.bin", nonce);
    NCryptBuffer parameter{static_cast<ULONG>(nonce.size()), NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE, nonce.data()};
    NCryptBufferDesc list{NCRYPTBUFFER_VERSION, 1, &parameter};
    size = 0;
    if (status == ERROR_SUCCESS)
        status = NCryptCreateClaim(subject, key, NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY, &list, claim.data(), static_cast<DWORD>(claim.size()), &size, 0);
    claim.resize(status == ERROR_SUCCESS ? size : 0);
    say("statement about a P-256 key: 0x%08lx, %zu bytes\n", status, claim.size());
    save(L"claim.bin", claim);
    if (subject)
        NCryptFreeObject(subject);
    NCryptFreeObject(key);
    save(L"report.txt", Bytes(report.begin(), report.end()));
    return blob.empty() || claim.empty() ? CREATE_FAILED : DONE;
}

// DONE means that the exchange reached its end. An answer of the TPM to a challenge, also a refusal, is a result.
static int open(NCRYPT_PROV_HANDLE provider)
{
    if (!serve())
        return NO_PIPE;
    ULONG connected_id = 0;
    if (!GetNamedPipeClientProcessId(channel, &connected_id) || connected_id != client_id)
        return OTHER_CLIENT;
    Bytes blob, challenge, other, challenge_own;
    if (!receive(blob) || !receive(challenge) || !receive(other))
        return BAD_EXCHANGE;
    require_client();
    NCRYPT_KEY_HANDLE key = 0;
    const SECURITY_STATUS status = NCryptImportKey(provider, 0, BCRYPT_OPAQUE_KEY_BLOB, nullptr, &key, blob.data(), static_cast<DWORD>(blob.size()), NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS)
        return IMPORT_FAILED;
    say("import of the blob: 0x%08lx, %zu bytes\n", status, blob.size());
    const Bytes answer = open_challenge(key, "challenge", challenge);
    const Bytes answer_other = open_challenge(key, "challenge for another key", other);
    NCryptFreeObject(key);
    require_client();
    const NCRYPT_KEY_HANDLE own = attestation_key(provider);
    const Bytes binding = own ? property("PCP_TPM12_IDBINDING", own, NCRYPT_PCP_TPM12_IDBINDING_PROPERTY) : Bytes();
    if (!send(binding.data(), binding.size()) || !receive(challenge_own))
        return BAD_EXCHANGE;
    const Bytes answer_own = open_challenge(own, "challenge for its own key", challenge_own);
    if (own)
        NCryptFreeObject(own);
    const bool sent = send(answer.data(), answer.size()) && send(answer_other.data(), answer_other.size()) && send(answer_own.data(), answer_own.size())
        && send(report.data(), report.size()) && FlushFileBuffers(channel);
    return sent ? DONE : BAD_EXCHANGE;
}

static bool elevated()
{
    HANDLE token = nullptr;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);
    CloseHandle(token);
    return elevation.TokenIsElevated != 0;
}

int main(int argc, char** argv)
{
    const bool opening = argc == 4 && strcmp(argv[1], "open") == 0;
    if (!opening && !(argc == 3 && strcmp(argv[1], "create") == 0 && strlen(argv[2]) <= 200))
        return WRONG_USE;
    if (!opening)
        folder.assign(argv[2], argv[2] + strlen(argv[2]));
    else if (!choose_client(argv[2], argv[3]))
        return OTHER_CLIENT;
    else if (CreateThread(nullptr, 0, watch, nullptr, 0, nullptr) == nullptr)
        return TOO_LATE;
    say("administrator rights: %s\n", elevated() ? "yes" : "no");
    NCRYPT_PROV_HANDLE provider = 0;
    const SECURITY_STATUS status = NCryptOpenStorageProvider(&provider, MS_PLATFORM_KEY_STORAGE_PROVIDER, 0);
    say("provider: 0x%08lx\n", status);
    if (status != ERROR_SUCCESS)
        return NO_PROVIDER;
    const int code = opening ? open(provider) : create(provider);
    NCryptFreeObject(provider);
    return code;
}
