/* C ABI header for ember-ffi (zero-knowledge E2EE family status protocol).
 * All returned `char*` strings are NUL-terminated UTF-8 owned by the caller; free with `ember_string_free`.
 */
#ifndef EMBER_C_H
#define EMBER_C_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void ember_string_free(char* s);

const char* ember_default_relay_url(void);

char* ember_sanitize_title(const char* raw);

char* ember_validate_relay_url(const char* raw, char** out_error);

char* ember_generate_share_json(const char* app, const char* device_name, const char* helper_name,
                                const char* relay_url, char** out_error);

char* ember_encode_pairing_code(const char* share_json, char** out_error);

char* ember_decode_pairing_code_json(const char* code, char** out_error);

char* ember_derive_mailbox_id(const char* circle_key_b64, const char* device_id, bool legacy_hearth_v1,
                              char** out_error);

char* ember_derive_push_token(const char* circle_key_b64, const char* device_id, char** out_error);

char* ember_derive_push_token_hash(const char* circle_key_b64, const char* device_id, char** out_error);

char* ember_relay_box_url(const char* relay_url, const char* mailbox_id, char** out_error);

char* ember_encrypt_beacon_json(const char* beacon_json, const char* circle_key_b64, bool legacy_hearth_v1,
                                char** out_error);

char* ember_evaluate_member_json(const char* member_json, const char* envelope_json_or_null,
                                 const char* fetch_error_or_null, uint64_t now_unix_secs,
                                 char** out_updated_member_json, char** out_error);

#ifdef __cplusplus
}
#endif

#endif /* EMBER_C_H */
