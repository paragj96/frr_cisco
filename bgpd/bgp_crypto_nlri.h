// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP Crypto Routes NLRI encoding/decoding
 * Copyright (C) 2025 FRR Contributors
 */

#ifndef _FRR_BGP_CRYPTO_NLRI_H
#define _FRR_BGP_CRYPTO_NLRI_H

#include <zebra.h>
#include "prefix.h"
#include "stream.h"

/* Memory types */
DECLARE_MTYPE(BGP_CRYPTO_NLRI);

/*
 * Crypto Routes NLRI Type definitions
 * Used to identify the type of cryptographic routing information
 */
enum bgp_crypto_nlri_type {
	BGP_CRYPTO_NLRI_TYPE_RESERVED = 0,
	BGP_CRYPTO_NLRI_TYPE_CRYPTO_ROUTE = 1,     /* Standard crypto route entry */
	BGP_CRYPTO_NLRI_TYPE_KEY_MATERIAL = 2,     /* Cryptographic key material */
	BGP_CRYPTO_NLRI_TYPE_SIGNATURE = 3,        /* Signature-based validation */
	BGP_CRYPTO_NLRI_TYPE_POLICY = 4,           /* Crypto policy advertisement */
};

/*
 * BGP Crypto Route NLRI Structure
 * Encodes cryptographic routing information for the crypto_routes AFI/SAFI
 */
struct bgp_crypto_nlri {
	uint8_t type;                      /* NLRI type (see bgp_crypto_nlri_type) */
	uint16_t length;                   /* Length of payload data */
	uint8_t *data;                     /* Opaque payload data */
	struct prefix prefix;              /* Synthetic prefix for RIB storage */
	uint32_t id;                       /* Unique identifier (for deduplication) */
};

/* Hash function and structure for NLRI interning */
struct bgp_crypto_nlri_hash_item {
	RB_ENTRY(bgp_crypto_nlri_hash_item) entry;
	uint32_t id;
	struct bgp_crypto_nlri *nlri;
};

typedef RB_HEAD(bgp_crypto_nlri_hash_head, bgp_crypto_nlri_hash_item)
	bgp_crypto_nlri_hash_head_t;

/*
 * Function declarations
 */

/**
 * Allocate a new crypto_routes NLRI structure
 *
 * @return newly allocated NLRI or NULL on failure
 */
extern struct bgp_crypto_nlri *bgp_crypto_nlri_alloc(void);

/**
 * Free a crypto_routes NLRI structure and its associated memory
 *
 * @param nlri pointer to NLRI structure to free
 */
extern void bgp_crypto_nlri_free(struct bgp_crypto_nlri *nlri);

/**
 * Decode crypto_routes NLRI from stream
 *
 * Reads and validates a crypto route NLRI from the input stream.
 * Validates length fields and detects malformed/truncated data.
 *
 * @param s stream to read from (must have STREAM_READABLE() bytes)
 * @param nlri output parameter for decoded NLRI
 * @return 0 on success, -1 on malformed/invalid input
 *         (stream position may be partially advanced on error)
 */
extern int bgp_crypto_nlri_decode(struct stream *s, struct bgp_crypto_nlri *nlri);

/**
 * Encode crypto_routes NLRI to stream
 *
 * Writes a crypto route NLRI to the output stream with proper formatting.
 * Validates that lengths are within reasonable bounds.
 *
 * @param s stream to write to
 * @param nlri NLRI to encode
 * @return 0 on success, -1 on encoding error (stream too small, invalid data)
 */
extern int bgp_crypto_nlri_encode(struct stream *s,
				  const struct bgp_crypto_nlri *nlri);

/**
 * Parse crypto_routes NLRI from UPDATE message
 *
 * Entry point for bgp_packet.c UPDATE message processing.
 * Processes a complete MP_REACH_NLRI or MP_UNREACH_NLRI block for crypto_routes.
 * Calls bgp_update() or bgp_withdraw() for each route.
 *
 * @param peer peer that sent the UPDATE
 * @param attr attributes for the routes (NULL if withdrawing)
 * @param packet the NLRI packet data (from MP_REACH/MP_UNREACH)
 * @param mp_withdraw true if this is a withdrawal, false if update
 * @return BGP_NLRI_PARSE_OK on success, BGP_NLRI_PARSE_ERROR on failure
 */
extern int bgp_nlri_parse_crypto_routes(struct peer *peer, struct attr *attr,
					 struct bgp_nlri *packet);

/**
 * Validate crypto_routes NLRI data
 *
 * Performs validation checks on a decoded NLRI:
 * - Type field is valid (not reserved)
 * - Length field is reasonable (not zero, not exceeding max)
 * - Data pointer is valid and complete
 *
 * @param nlri NLRI to validate
 * @return 0 if valid, -1 if validation fails
 */
extern int bgp_crypto_nlri_validate(const struct bgp_crypto_nlri *nlri);

/**
 * Check if stream has sufficient data for a valid NLRI header
 *
 * Validates that at least 3 bytes (type + length) are available.
 * Does not consume stream data.
 *
 * @param s stream to check
 * @return 1 if sufficient data, 0 otherwise
 */
extern int bgp_crypto_nlri_check_header(struct stream *s);

#endif /* _FRR_BGP_CRYPTO_NLRI_H */
