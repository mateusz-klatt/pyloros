#include <pyloros/pyloros.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    if (pyloros_abi_version() != PYLOROS_ABI_V1_0) {
        fprintf(stderr, "Unexpected pyloros_abi_version()\n");
        return 1;
    }

    pyloros_client_t client = (pyloros_client_t)1;
    if (pyloros_client_open_remote(NULL, 0, &client) != PYLOROS_E_ARGUMENT || client != 0) {
        fprintf(stderr, "Unexpected pyloros_client_open_remote(NULL) result\n");
        return 1;
    }

    pyloros_attempt_t attempt = (pyloros_attempt_t)1;
    if (pyloros_attempt_start(0, NULL, &attempt) != PYLOROS_E_HANDLE || attempt != 0) {
        fprintf(stderr, "Unexpected pyloros_attempt_start(0) result\n");
        return 1;
    }

    pyloros_result_v1 res;
    memset(&res, 0, sizeof(res));
    res.struct_size = (uint32_t)sizeof(res);
    if (pyloros_attempt_poll(0, &res) != PYLOROS_E_HANDLE) {
        fprintf(stderr, "Unexpected pyloros_attempt_poll(0) result\n");
        return 1;
    }

    pyloros_prompt_v1 prompt;
    memset(&prompt, 0, sizeof(prompt));
    prompt.struct_size = (uint32_t)sizeof(prompt);
    if (pyloros_attempt_get_prompt(0, &prompt) != PYLOROS_E_HANDLE) {
        fprintf(stderr, "Unexpected pyloros_attempt_get_prompt(0) result\n");
        return 1;
    }

    if (pyloros_attempt_ack_prompt(0, 1) != PYLOROS_E_HANDLE) {
        fprintf(stderr, "Unexpected pyloros_attempt_ack_prompt(0) result\n");
        return 1;
    }

    if (pyloros_attempt_cancel(0) != PYLOROS_E_HANDLE) {
        fprintf(stderr, "Unexpected pyloros_attempt_cancel(0) result\n");
        return 1;
    }

    if (pyloros_attempt_release(0) != PYLOROS_E_HANDLE) {
        fprintf(stderr, "Unexpected pyloros_attempt_release(0) result\n");
        return 1;
    }

    if (pyloros_client_close(0, 0) != PYLOROS_E_HANDLE) {
        fprintf(stderr, "Unexpected pyloros_client_close(0) result\n");
        return 1;
    }

    if (pyloros_client_release(0) != PYLOROS_E_HANDLE) {
        fprintf(stderr, "Unexpected pyloros_client_release(0) result\n");
        return 1;
    }

    return 0;
}
