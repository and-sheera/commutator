#ifndef COMMUTATOR_ROUTING_CORE_H
#define COMMUTATOR_ROUTING_CORE_H

#include <stdint.h>

typedef struct CommutatorPolicy CommutatorPolicy;
typedef struct CommutatorNetworkClaims CommutatorNetworkClaims;

// Ranks are zero-based, with -1 for no match. Build before sharing the handle.
CommutatorPolicy *commutator_policy_new(int32_t direction_count, int32_t fallback);
void commutator_policy_free(CommutatorPolicy *policy);
void commutator_policy_add_domain(CommutatorPolicy *policy, int32_t direction, const uint8_t *domain, uint32_t length);

// Addresses are in network order as integers. IPv4 uses the low 32 bits only.
void commutator_policy_add_network(CommutatorPolicy *policy, int32_t direction, uint32_t family,
                                   uint64_t high, uint64_t low, uint32_t prefix);
int32_t commutator_policy_match_domain(const CommutatorPolicy *policy, const uint8_t *name, uint32_t length);
int32_t commutator_policy_match_address(const CommutatorPolicy *policy, uint32_t family, uint64_t high,
                                        uint64_t low, int32_t name_rank);
int32_t commutator_policy_select(const CommutatorPolicy *policy, int32_t matched);
int32_t commutator_select_direction(int32_t matched, int32_t fallback);

CommutatorNetworkClaims *commutator_network_claims_new(void);
void commutator_network_claims_free(CommutatorNetworkClaims *claims);
uint32_t commutator_network_claim(CommutatorNetworkClaims *claims, uint32_t family, uint64_t high,
                                  uint64_t low, uint32_t prefix);

#define COMMUTATOR_PATH_DIRECT 0
#define COMMUTATOR_PATH_TUNNEL_UP 1
#define COMMUTATOR_PATH_TUNNEL_DOWN 2
#define COMMUTATOR_PATH_UNAVAILABLE 3
#define COMMUTATOR_TRAFFIC_BLOCKED 0
#define COMMUTATOR_TRAFFIC_DIRECT 1
#define COMMUTATOR_TRAFFIC_TUNNEL 2

uint32_t commutator_policy_traffic(uint32_t path, uint32_t block_when_down);

// Settings, rules, route transfer, network layout and versions: an operation and JSON in, and
// {"ok": ...} or {"error": "..."} out. Free the reply with commutator_string_free.
char *commutator_call(const char *operation, const char *input);
void commutator_string_free(char *value);

#endif
