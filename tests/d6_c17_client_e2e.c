#include "ugarit/libugarit.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail(const char *msg, ugarit_status_t st) {
    fprintf(stderr, "C17 E2E FAIL: %s (status=%d)\n", msg, (int)st);
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 5 && argc != 7) {
        fprintf(stderr, "Usage: %s <port> <ca_file> <user> <password> [<client_cert> <client_key>]\n", argv[0]);
        return 2;
    }

    const uint16_t port = (uint16_t)strtoul(argv[1], NULL, 10);
    const char *ca_file = argv[2];
    const char *user = argv[3];
    const char *password = argv[4];
    const char *client_cert = (argc == 7) ? argv[5] : NULL;
    const char *client_key = (argc == 7) ? argv[6] : NULL;

    /* 1. Verify wrong password is rejected (use distinct user so operator is not rate-limited) */
    ugarit_connect_options_t bad_opts = {
        .host = "127.0.0.1",
        .port = port,
        .ca_file = ca_file,
        .client_cert_file = client_cert,
        .client_key_file = client_key,
        .username = "wrong-user",
        .password = "wrong-password-1234",
        .io_timeout_ms = 10000U
    };
    ugarit_client_t *bad_client = NULL;
    ugarit_status_t st = ugarit_client_connect(&bad_opts, &bad_client);
    if (st != UGARIT_ERR_PERMISSION_DENIED || bad_client != NULL) {
        if (bad_client) ugarit_client_close(bad_client);
        return fail("wrong password should return PERMISSION_DENIED", st);
    }

    /* 2. Connect with real password over TLS 1.3 + SCRAM-SHA-256-PLUS */
    ugarit_connect_options_t opts = {
        .host = "127.0.0.1",
        .port = port,
        .ca_file = ca_file,
        .client_cert_file = client_cert,
        .client_key_file = client_key,
        .username = user,
        .password = password,
        .io_timeout_ms = 10000U
    };
    ugarit_client_t *client = NULL;
    st = ugarit_client_connect(&opts, &client);
    if (st != UGARIT_OK || !client) {
        return fail("connect", st);
    }

    const char *ddl = "CREATE TABLE items (id BIGINT PRIMARY KEY, price DOUBLE, label TEXT, active BOOLEAN, note TEXT)";
    ugarit_result_t *res = NULL;
    st = ugarit_client_execute(client, ddl, 0U, &res);
    if (st == UGARIT_OK) {
        if (!res) {
            ugarit_client_close(client);
            return fail("CREATE TABLE", st);
        }
        ugarit_result_free(res);

        const char *ins = "INSERT INTO items VALUES (7, 19.5, 'widget', true, NULL)";
        st = ugarit_client_execute(client, ins, 0U, &res);
        if (st != UGARIT_OK || !res) {
            ugarit_client_close(client);
            return fail("INSERT", st);
        }
        if (ugarit_result_affected_rows(res) != 1ULL) {
            ugarit_result_free(res);
            ugarit_client_close(client);
            return fail("affected_rows != 1", UGARIT_ERR_CORRUPTION);
        }
        ugarit_result_free(res);
    } else if (st != UGARIT_ERR_ALREADY_EXISTS) {
        ugarit_client_close(client);
        return fail("CREATE TABLE", st);
    }

    const char *sel = "SELECT id, price, label, active, note FROM items WHERE id = 7";
    st = ugarit_client_execute(client, sel, 0U, &res);
    if (st != UGARIT_OK || !res) {
        ugarit_client_close(client);
        return fail("SELECT", st);
    }

    if (ugarit_result_column_count(res) != 5U || ugarit_result_row_count(res) != 1U) {
        ugarit_result_free(res);
        ugarit_client_close(client);
        return fail("unexpected shape", UGARIT_ERR_CORRUPTION);
    }

    int64_t id_val = 0;
    double price_val = 0.0;
    const char *label_val = NULL;
    size_t label_len = 0U;
    int active_val = 0;

    if (ugarit_result_get_int64(res, 0U, 0U, &id_val) != UGARIT_OK || id_val != 7 ||
        ugarit_result_get_double(res, 0U, 1U, &price_val) != UGARIT_OK || fabs(price_val - 19.5) > 1e-9 ||
        ugarit_result_get_text(res, 0U, 2U, &label_val, &label_len) != UGARIT_OK ||
        label_len != 6U || strcmp(label_val, "widget") != 0 ||
        ugarit_result_get_bool(res, 0U, 3U, &active_val) != UGARIT_OK || active_val != 1 ||
        ugarit_result_value_type(res, 0U, 4U) != UGARIT_VAL_NULL) {
        ugarit_result_free(res);
        ugarit_client_close(client);
        return fail("typed row value mismatch", UGARIT_ERR_CORRUPTION);
    }

    ugarit_result_free(res);

    /* 3. Verify normal SQL error keeps the connection usable */
    res = NULL;
    st = ugarit_client_execute(client, "SELECT FROM", 0U, &res);
    if (st == UGARIT_OK || res != NULL) {
        if (res) ugarit_result_free(res);
        ugarit_client_close(client);
        return fail("invalid SQL should fail", st);
    }
    uint32_t err_detail = 0U;
    char err_buf[128] = {0};
    if (ugarit_client_last_error(client, &err_detail, err_buf, sizeof(err_buf)) != st) {
        ugarit_client_close(client);
        return fail("last_error status mismatch", st);
    }
    if (err_buf[0] == '\0' || strcmp(err_buf, "Server returned error") == 0) {
        ugarit_client_close(client);
        return fail("last_error message not propagated from server", st);
    }
    st = ugarit_client_execute(client, "SELECT id FROM items WHERE id = 7", 0U, &res);
    if (st != UGARIT_OK || !res || ugarit_result_row_count(res) != 1U) {
        if (res) ugarit_result_free(res);
        ugarit_client_close(client);
        return fail("connection should remain reusable after SQL error", st);
    }
    ugarit_result_free(res);
    ugarit_client_close(client);

    /* 4. Verify payload exceeding max_frame_payload_bytes fails cleanly */
    ugarit_connect_options_t small_opts = opts;
    small_opts.max_frame_payload_bytes = 256U;
    ugarit_client_t *small_client = NULL;
    st = ugarit_client_connect(&small_opts, &small_client);
    if (st != UGARIT_OK || !small_client) {
        return fail("connect small_opts", st);
    }
    char big_sql[320];
    memset(big_sql, ' ', sizeof(big_sql));
    memcpy(big_sql, "SELECT id FROM items WHERE id = 7", 33U);
    big_sql[sizeof(big_sql) - 1U] = '\0';
    res = NULL;
    st = ugarit_client_execute(small_client, big_sql, 0U, &res);
    if (st != UGARIT_ERR_LIMIT_EXCEEDED || res != NULL) {
        if (res) ugarit_result_free(res);
        ugarit_client_close(small_client);
        return fail("oversize SQL should return LIMIT_EXCEEDED", st);
    }
    ugarit_client_close(small_client);

    printf("D6 C17 E2E OK\n");
    return 0;
}
