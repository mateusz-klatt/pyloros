/* Proposed ABI 1.0 for the remote mTLS client. Declarations only.
 * See docs/c-abi.md and tests/abi/cases.json.
 * The application supplies trusted account keys, never a caller-chosen challenge.
 */
#ifndef PYLOROS_PUBLIC_H_INCLUDED
#define PYLOROS_PUBLIC_H_INCLUDED

#include <stdint.h>
#include <stddef.h>

#if UINTPTR_MAX != UINT64_MAX
# error "This draft covers 64-bit targets only"
#endif

#if defined(_WIN32)
# if defined(PYLOROS_BUILDING_LIBRARY)
#  define PYLOROS_API __declspec(dllexport)
# else
#  define PYLOROS_API __declspec(dllimport)
# endif
# define PYLOROS_CALL __cdecl
#elif defined(__GNUC__) || defined(__clang__)
# define PYLOROS_API __attribute__((visibility("default")))
# define PYLOROS_CALL
#else
# define PYLOROS_API
# define PYLOROS_CALL
#endif

#ifdef __cplusplus
# define PYLOROS_NOTHROW noexcept
extern "C" {
#else
# define PYLOROS_NOTHROW
#endif

#define PYLOROS_ABI_V1_0 UINT32_C(0x00010000)
#define PYLOROS_NO_KEY   UINT32_MAX

/* Positive, process-local tokens with type and generation checks. Never cast
 * them to addresses. Zero and all-bits-set are invalid. */
typedef uintptr_t pyloros_client_t;
typedef uintptr_t pyloros_attempt_t;
typedef int32_t pyloros_rc_t;
typedef int32_t pyloros_state_t;

/* A call result is not an authentication decision. */
#define PYLOROS_OK                   0
#define PYLOROS_E_ARGUMENT         (-1)
#define PYLOROS_E_ABI              (-2)
#define PYLOROS_E_HANDLE           (-3)
#define PYLOROS_E_CONFIG           (-4)
#define PYLOROS_E_KEY              (-5)
#define PYLOROS_E_CAPACITY         (-6)
#define PYLOROS_E_NO_PROMPT        (-7)
#define PYLOROS_E_PROMPT_ID        (-8)
#define PYLOROS_E_RESOLVED         (-9)
#define PYLOROS_E_INTERNAL        (-10)
#define PYLOROS_E_DRAIN_TIMEOUT   (-11)
#define PYLOROS_E_CLOSED          (-12)
#define PYLOROS_E_POLICY          (-13)

/* Poll states. Check rc == PYLOROS_OK before interpreting any state.
 * Only PYLOROS_VERIFIED establishes the possession factor. */
#define PYLOROS_INVALID               0
#define PYLOROS_PENDING               1
#define PYLOROS_PROMPT                2
#define PYLOROS_VERIFIED            100
#define PYLOROS_NOT_VERIFIED        101
#define PYLOROS_HOST_DENIED         102
#define PYLOROS_REJECTED            103
#define PYLOROS_BUSY                104
#define PYLOROS_TIMEOUT             105
#define PYLOROS_CANCELLED           106
#define PYLOROS_UNAVAILABLE         107
#define PYLOROS_SIGNING_FAILED      108
#define PYLOROS_UNREACHABLE         109
#define PYLOROS_TLS_ERROR           110
#define PYLOROS_PROTOCOL_MISMATCH   111
#define PYLOROS_PROTOCOL_ERROR      112
#define PYLOROS_REMOTE_ERROR        113
#define PYLOROS_INTERNAL_ERROR      114
#define PYLOROS_PROMPT_NOT_SHOWN    115
#define PYLOROS_PROFILE_DENIED      116

/* One bit per profile. SDKs default to PIV. The application must enforce
 * password-first and failed-attempt lockout for both EMV profiles. */
#define PYLOROS_PROFILE_PIV_P256        1
#define PYLOROS_PROFILE_MASTERCARD_CDA  2
#define PYLOROS_PROFILE_VISA_FDDA       4

/* A local observation about message processing order, never proof of user intent. */
#define PYLOROS_RESULT_RESPONSE_BEFORE_ACK 1

/* Caller-owned input. All lengths are in bytes, excluding any terminator.
 * Set reserved fields to zero. Set struct_size to sizeof the exact v1 type. */
typedef struct pyloros_bytes_v1 {
    const uint8_t *data;
    uint32_t size;
    uint32_t reserved;
} pyloros_bytes_v1;

typedef struct pyloros_key_v1 {
    uint32_t profile; /* exactly one known profile */
    uint32_t reserved;
    pyloros_bytes_v1 public_key_pem;
} pyloros_key_v1;

typedef struct pyloros_start_v1 {
    uint32_t struct_size;
    uint32_t timeout_ms; /* 0 uses remote.conf, otherwise 100..60000, capped by config */
    pyloros_bytes_v1 account_utf8; /* 1..256 bytes, local only, never sent or logged */
    const pyloros_key_v1 *keys; /* trusted account snapshot in original order */
    uint32_t key_count; /* 1..16 */
    uint32_t allowed_profiles; /* nonzero mask of known profiles */
} pyloros_start_v1;

/* Caller initializes struct_size and clears all other fields before a call. */
typedef struct pyloros_result_v1 {
    uint32_t struct_size;
    pyloros_state_t state;
    uint32_t key_index; /* zero-based for VERIFIED only, otherwise PYLOROS_NO_KEY */
    uint32_t profile; /* matched key profile for VERIFIED only, otherwise 0 */
    uint32_t flags; /* PYLOROS_RESULT_* bits for VERIFIED only, otherwise 0 */
    uint32_t reserved;
} pyloros_result_v1;

typedef struct pyloros_prompt_v1 {
    uint32_t struct_size;
    uint32_t remaining_ms;
    uint64_t prompt_id;
    uint32_t host_size;
    uint32_t code_size;
    uint8_t server_dns[256]; /* ASCII, length host_size */
    uint8_t comparison_code[12]; /* 9 ASCII bytes, XXXX-XXXX */
    uint32_t reserved;
} pyloros_prompt_v1;

/* ABI version = (major << 16) | minor. No connection or global initialization. */
PYLOROS_API uint32_t PYLOROS_CALL pyloros_abi_version(void) PYLOROS_NOTHROW;

/* Absolute path of 1..4096 UTF-8 bytes required. Local file I/O may block. Open during application setup. */
PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_open_remote(
    const uint8_t *config_path_utf8, uint32_t path_size,
    pyloros_client_t *out_client) PYLOROS_NOTHROW;

/* Inputs are copied before return. No DNS or socket wait on the calling thread. */
PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_start(
    pyloros_client_t client, const pyloros_start_v1 *input,
    pyloros_attempt_t *out_attempt) PYLOROS_NOTHROW;

/* Nonblocking snapshots. Repeated polls report the same terminal result. */
PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_poll(
    pyloros_attempt_t attempt, pyloros_result_v1 *out_result) PYLOROS_NOTHROW;

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_get_prompt(
    pyloros_attempt_t attempt, pyloros_prompt_v1 *out_prompt) PYLOROS_NOTHROW;

/* Acknowledge display reported by the application. This cannot prove intent. */
PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_ack_prompt(
    pyloros_attempt_t attempt, uint64_t prompt_id) PYLOROS_NOTHROW;

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_cancel(
    pyloros_attempt_t attempt) PYLOROS_NOTHROW;

/* Release invalidates the token. These calls never wait for the worker. */
PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_release(
    pyloros_attempt_t attempt) PYLOROS_NOTHROW;

/* Stop new starts. Wait at most max_wait_ms for outstanding work, then allow
 * a later retry. Never call this from a managed finalizer or a Cleaner. */
PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_close(
    pyloros_client_t client, uint32_t max_wait_ms) PYLOROS_NOTHROW;

/* Existing attempts hold a reference and can finish independently. */
PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_release(
    pyloros_client_t client) PYLOROS_NOTHROW;

#ifdef __cplusplus
}
#endif

#if defined(__cplusplus)
# define PYLOROS_ASSERT_LAYOUT(expr) static_assert((expr), #expr)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
# define PYLOROS_ASSERT_LAYOUT(expr) _Static_assert((expr), #expr)
#endif
#ifdef PYLOROS_ASSERT_LAYOUT
PYLOROS_ASSERT_LAYOUT(sizeof(pyloros_bytes_v1) == 16);
PYLOROS_ASSERT_LAYOUT(sizeof(pyloros_key_v1) == 24);
PYLOROS_ASSERT_LAYOUT(offsetof(pyloros_key_v1, public_key_pem) == 8);
PYLOROS_ASSERT_LAYOUT(sizeof(pyloros_start_v1) == 40);
PYLOROS_ASSERT_LAYOUT(offsetof(pyloros_start_v1, keys) == 24);
PYLOROS_ASSERT_LAYOUT(sizeof(pyloros_result_v1) == 24);
PYLOROS_ASSERT_LAYOUT(offsetof(pyloros_result_v1, flags) == 16);
PYLOROS_ASSERT_LAYOUT(sizeof(pyloros_prompt_v1) == 296);
PYLOROS_ASSERT_LAYOUT(offsetof(pyloros_prompt_v1, server_dns) == 24);
PYLOROS_ASSERT_LAYOUT(offsetof(pyloros_prompt_v1, comparison_code) == 280);
# undef PYLOROS_ASSERT_LAYOUT
#endif
#endif
