#include <pyloros/pyloros.h>

#ifdef __cplusplus
# include <type_traits>
# define ABI_ASSERT static_assert
# define ABI_ALIGNOF alignof
# define ABI_NOEXCEPT noexcept
# define EXPECT_TYPE(expr, type) ABI_ASSERT((std::is_same_v<decltype(expr), type>), #expr " type")
#else
# define ABI_ASSERT _Static_assert
# define ABI_ALIGNOF _Alignof
# define ABI_NOEXCEPT
# define EXPECT_TYPE(expr, type) ABI_ASSERT(_Generic((expr), type: 1, default: 0), #expr " type")
#endif

#ifdef _WIN32
# define ABI_CALL __cdecl
#else
# define ABI_CALL
#endif

#define EXPECT_LAYOUT(type, size, alignment)                                   \
    ABI_ASSERT(sizeof(type) == (size), #type " size");                        \
    ABI_ASSERT(ABI_ALIGNOF(type) == (alignment), #type " alignment")

#define EXPECT_FIELD(type, field, offset, pointer_type)                        \
    ABI_ASSERT(offsetof(type, field) == (offset), #type "." #field " offset"); \
    EXPECT_TYPE(&((type *)0)->field, pointer_type)

ABI_ASSERT(PYLOROS_ABI_V1_0 == UINT32_C(0x00010000), "ABI 1.0 version");
ABI_ASSERT(PYLOROS_NO_KEY == UINT32_MAX, "missing key index");
EXPECT_TYPE((pyloros_client_t)0, uintptr_t);
EXPECT_TYPE((pyloros_attempt_t)0, uintptr_t);
EXPECT_TYPE((pyloros_rc_t)0, int32_t);
EXPECT_TYPE((pyloros_state_t)0, int32_t);

EXPECT_LAYOUT(pyloros_bytes_v1, 16, 8);
EXPECT_FIELD(pyloros_bytes_v1, data, 0, const uint8_t **);
EXPECT_FIELD(pyloros_bytes_v1, size, 8, uint32_t *);
EXPECT_FIELD(pyloros_bytes_v1, reserved, 12, uint32_t *);

EXPECT_LAYOUT(pyloros_key_v1, 24, 8);
EXPECT_FIELD(pyloros_key_v1, profile, 0, uint32_t *);
EXPECT_FIELD(pyloros_key_v1, reserved, 4, uint32_t *);
EXPECT_FIELD(pyloros_key_v1, public_key_pem, 8, pyloros_bytes_v1 *);

EXPECT_LAYOUT(pyloros_start_v1, 40, 8);
EXPECT_FIELD(pyloros_start_v1, struct_size, 0, uint32_t *);
EXPECT_FIELD(pyloros_start_v1, timeout_ms, 4, uint32_t *);
EXPECT_FIELD(pyloros_start_v1, account_utf8, 8, pyloros_bytes_v1 *);
EXPECT_FIELD(pyloros_start_v1, keys, 24, const pyloros_key_v1 **);
EXPECT_FIELD(pyloros_start_v1, key_count, 32, uint32_t *);
EXPECT_FIELD(pyloros_start_v1, allowed_profiles, 36, uint32_t *);

EXPECT_LAYOUT(pyloros_result_v1, 24, 4);
EXPECT_FIELD(pyloros_result_v1, struct_size, 0, uint32_t *);
EXPECT_FIELD(pyloros_result_v1, state, 4, pyloros_state_t *);
EXPECT_FIELD(pyloros_result_v1, key_index, 8, uint32_t *);
EXPECT_FIELD(pyloros_result_v1, profile, 12, uint32_t *);
EXPECT_FIELD(pyloros_result_v1, flags, 16, uint32_t *);
EXPECT_FIELD(pyloros_result_v1, reserved, 20, uint32_t *);

EXPECT_LAYOUT(pyloros_prompt_v1, 296, 8);
EXPECT_FIELD(pyloros_prompt_v1, struct_size, 0, uint32_t *);
EXPECT_FIELD(pyloros_prompt_v1, remaining_ms, 4, uint32_t *);
EXPECT_FIELD(pyloros_prompt_v1, prompt_id, 8, uint64_t *);
EXPECT_FIELD(pyloros_prompt_v1, host_size, 16, uint32_t *);
EXPECT_FIELD(pyloros_prompt_v1, code_size, 20, uint32_t *);
EXPECT_FIELD(pyloros_prompt_v1, server_dns, 24, uint8_t (*)[256]);
EXPECT_FIELD(pyloros_prompt_v1, comparison_code, 280, uint8_t (*)[12]);
EXPECT_FIELD(pyloros_prompt_v1, reserved, 292, uint32_t *);

typedef uint32_t (ABI_CALL *abi_version_fn)(void) ABI_NOEXCEPT;
typedef pyloros_rc_t (ABI_CALL *client_open_fn)(
    const uint8_t *, uint32_t, pyloros_client_t *) ABI_NOEXCEPT;
typedef pyloros_rc_t (ABI_CALL *attempt_start_fn)(
    pyloros_client_t, const pyloros_start_v1 *, pyloros_attempt_t *) ABI_NOEXCEPT;
typedef pyloros_rc_t (ABI_CALL *attempt_poll_fn)(
    pyloros_attempt_t, pyloros_result_v1 *) ABI_NOEXCEPT;
typedef pyloros_rc_t (ABI_CALL *attempt_get_prompt_fn)(
    pyloros_attempt_t, pyloros_prompt_v1 *) ABI_NOEXCEPT;
typedef pyloros_rc_t (ABI_CALL *attempt_ack_prompt_fn)(
    pyloros_attempt_t, uint64_t) ABI_NOEXCEPT;
typedef pyloros_rc_t (ABI_CALL *attempt_action_fn)(pyloros_attempt_t) ABI_NOEXCEPT;
typedef pyloros_rc_t (ABI_CALL *client_close_fn)(pyloros_client_t, uint32_t) ABI_NOEXCEPT;
typedef pyloros_rc_t (ABI_CALL *client_release_fn)(pyloros_client_t) ABI_NOEXCEPT;

EXPECT_TYPE(&pyloros_abi_version, abi_version_fn);
EXPECT_TYPE(&pyloros_client_open_remote, client_open_fn);
EXPECT_TYPE(&pyloros_attempt_start, attempt_start_fn);
EXPECT_TYPE(&pyloros_attempt_poll, attempt_poll_fn);
EXPECT_TYPE(&pyloros_attempt_get_prompt, attempt_get_prompt_fn);
EXPECT_TYPE(&pyloros_attempt_ack_prompt, attempt_ack_prompt_fn);
EXPECT_TYPE(&pyloros_attempt_cancel, attempt_action_fn);
EXPECT_TYPE(&pyloros_attempt_release, attempt_action_fn);
EXPECT_TYPE(&pyloros_client_close, client_close_fn);
EXPECT_TYPE(&pyloros_client_release, client_release_fn);
