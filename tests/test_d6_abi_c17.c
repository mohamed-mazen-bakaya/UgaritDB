#include "ugarit/libugarit.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "CHECK FAILED (%s:%d): %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

int main(void) {
    CHECK(ugarit_client_abi_version() == ((1U << 16U) | (3U << 8U) | 0U));
    CHECK(UGARIT_COL_INT64 == 1);
    CHECK(UGARIT_COL_DOUBLE == 2);
    CHECK(UGARIT_COL_TEXT == 3);
    CHECK(UGARIT_COL_BLOB == 4);
    CHECK(UGARIT_COL_BOOL == 5);

    CHECK(UGARIT_VAL_NULL == 0);
    CHECK(UGARIT_VAL_BOOL == 1);
    CHECK(UGARIT_VAL_INT64 == 2);
    CHECK(UGARIT_VAL_DOUBLE == 3);
    CHECK(UGARIT_VAL_TEXT == 4);

    ugarit_client_t *client = NULL;
    CHECK(ugarit_client_connect(NULL, &client) == UGARIT_ERR_INVALID_ARG);
    CHECK(client == NULL);

    ugarit_connect_options_t opts = {0};
    CHECK(ugarit_client_connect(&opts, &client) == UGARIT_ERR_INVALID_ARG);
    CHECK(client == NULL);

    ugarit_connect_options_t empty_pw = {
        .host = "127.0.0.1",
        .port = 5432,
        .ca_file = "ca.pem",
        .username = "operator",
        .password = ""
    };
    CHECK(ugarit_client_connect(&empty_pw, &client) == UGARIT_ERR_INVALID_ARG);
    CHECK(client == NULL);

    ugarit_connect_options_t bad_payload = empty_pw;
    bad_payload.password = "SecretPassword123!";
    bad_payload.max_frame_payload_bytes = (16U * 1024U * 1024U) + 1U;
    CHECK(ugarit_client_connect(&bad_payload, &client) == UGARIT_ERR_LIMIT_EXCEEDED);
    CHECK(client == NULL);

    ugarit_connect_options_t low_iter = empty_pw;
    low_iter.password = "SecretPassword123!";
    low_iter.scram_max_iterations = 50000U;
    CHECK(ugarit_client_connect(&low_iter, &client) == UGARIT_ERR_INVALID_ARG);
    CHECK(client == NULL);

    ugarit_connect_options_t high_iter = empty_pw;
    high_iter.password = "SecretPassword123!";
    high_iter.scram_max_iterations = 2000000U;
    CHECK(ugarit_client_connect(&high_iter, &client) == UGARIT_ERR_INVALID_ARG);
    CHECK(client == NULL);

    ugarit_connect_options_t half_mtls = empty_pw;
    half_mtls.password = "SecretPassword123!";
    half_mtls.client_cert_file = "client.crt";
    CHECK(ugarit_client_connect(&half_mtls, &client) == UGARIT_ERR_INVALID_ARG);
    CHECK(client == NULL);

    /* A list of servers that cannot be read. */
    static const char *const bad_hosts[] = {"", ",", "a,", "a:0", "a:x", "a:70000", "a:", "[::1", "[::1]5", "[]:5"};
    for (size_t i = 0; i < sizeof(bad_hosts) / sizeof(bad_hosts[0]); ++i) {
        ugarit_connect_options_t hosts = empty_pw;
        hosts.password = "SecretPassword123!";
        hosts.host = bad_hosts[i];
        CHECK(ugarit_client_connect_target(&hosts, UGARIT_TARGET_ANY, &client) == UGARIT_ERR_INVALID_ARG);
        CHECK(client == NULL);
    }
    CHECK(ugarit_client_connect_target(NULL, UGARIT_TARGET_ANY, &client) == UGARIT_ERR_INVALID_ARG);
    CHECK(ugarit_client_server(NULL, NULL, NULL) == UGARIT_ERR_INVALID_ARG);
    CHECK(ugarit_client_is_open(NULL) == 0);

    ugarit_result_t *res = NULL;
    CHECK(ugarit_client_execute(NULL, "SELECT 1", 8U, &res) == UGARIT_ERR_INVALID_ARG);
    CHECK(res == NULL);

    CHECK(ugarit_result_affected_rows(NULL) == 0ULL);
    CHECK(ugarit_result_column_count(NULL) == 0U);
    CHECK(ugarit_result_column_name(NULL, 0U) == NULL);
    CHECK(ugarit_result_row_count(NULL) == 0U);
    CHECK(ugarit_result_value_type(NULL, 0U, 0U) == UGARIT_VAL_NULL);

    int64_t iv = 0;
    double dv = 0.0;
    int bv = 0;
    const char *tv = NULL;
    CHECK(ugarit_result_get_int64(NULL, 0U, 0U, &iv) == UGARIT_ERR_INVALID_ARG);
    CHECK(ugarit_result_get_double(NULL, 0U, 0U, &dv) == UGARIT_ERR_INVALID_ARG);
    CHECK(ugarit_result_get_bool(NULL, 0U, 0U, &bv) == UGARIT_ERR_INVALID_ARG);
    CHECK(ugarit_result_get_text(NULL, 0U, 0U, &tv, NULL) == UGARIT_ERR_INVALID_ARG);

    ugarit_result_free(NULL);
    ugarit_client_close(NULL);
    return 0;
}
