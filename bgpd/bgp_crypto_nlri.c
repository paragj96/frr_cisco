// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP Crypto Routes NLRI encoding/decoding implementation
 * Copyright (C) 2025 FRR Contributors
 */

#include <zebra.h>
#include <arpa/inet.h>

#include "stream.h"
#include "hash.h"
#include "log.h"
#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_crypto_nlri.h"

DEFINE_MTYPE(BGPD, BGP_CRYPTO_NLRI, "BGP Crypto Routes NLRI");

/* Constants for validation */
#define BGP_CRYPTO_NLRI_MIN_LENGTH 1          /* Minimum payload size */
#define BGP_CRYPTO_NLRI_MAX_LENGTH 65535      /* Maximum payload size */
#define BGP_CRYPTO_NLRI_HEADER_SIZE 3         /* type (1) + length (2) */
#define BGP_CRYPTO_NLRI_MAX_TOTAL_SIZE 65535  /* Max size of entire NLRI */

/**
 * bgp_crypto_nlri_alloc - Allocate a new crypto NLRI structure
 *
 * Allocates memory for a new bgp_crypto_nlri structure with zeroed fields.
 *
 * @return pointer to newly allocated NLRI, or NULL on memory error
 */
struct bgp_crypto_nlri *bgp_crypto_nlri_alloc(void)
{
	struct bgp_crypto_nlri *nlri;

	nlri = XCALLOC(MTYPE_BGP_CRYPTO_NLRI, sizeof(struct bgp_crypto_nlri));
	if (!nlri)
		return NULL;

	/* Initialize fields */
	nlri->type = BGP_CRYPTO_NLRI_TYPE_RESERVED;
	nlri->length = 0;
	nlri->data = NULL;
	nlri->id = 0;
	memset(&nlri->prefix, 0, sizeof(nlri->prefix));

	return nlri;
}

/**
 * bgp_crypto_nlri_free - Free a crypto NLRI structure
 *
 * Frees all memory associated with the NLRI, including the data payload.
 * Safe to call with NULL pointer.
 *
 * @param nlri pointer to NLRI to free
 */
void bgp_crypto_nlri_free(struct bgp_crypto_nlri *nlri)
{
	if (!nlri)
		return;

	if (nlri->data) {
		XFREE(MTYPE_BGP_CRYPTO_NLRI, nlri->data);
		nlri->data = NULL;
	}

	XFREE(MTYPE_BGP_CRYPTO_NLRI, nlri);
}

/**
 * bgp_crypto_nlri_check_header - Verify minimum header data available
 *
 * Checks if the stream has at least 3 bytes (type + length fields)
 * without consuming stream data.
 *
 * @param s stream to check (getp position should point to start of NLRI)
 * @return 1 if sufficient data, 0 otherwise
 */
int bgp_crypto_nlri_check_header(struct stream *s)
{
	if (!s)
		return 0;

	/* Need at least 1 byte for type + 2 bytes for length */
	if (STREAM_READABLE(s) < BGP_CRYPTO_NLRI_HEADER_SIZE)
		return 0;

	return 1;
}

/**
 * bgp_crypto_nlri_validate - Validate decoded NLRI fields
 *
 * Performs semantic validation on a decoded NLRI structure:
 * - Type field is not reserved (must be 1-255, not 0)
 * - Length field is within acceptable bounds
 * - Data pointer is valid if length > 0
 *
 * @param nlri NLRI structure to validate
 * @return 0 if valid, -1 if validation fails
 */
int bgp_crypto_nlri_validate(const struct bgp_crypto_nlri *nlri)
{
	if (!nlri)
		return -1;

	/* Type field validation: 0 is reserved, 1-255 are valid */
	if (nlri->type == BGP_CRYPTO_NLRI_TYPE_RESERVED) {
		flog_warn(EC_BGP_PACKET, "[CRYPTO_NLRI] Invalid NLRI type: reserved (0)");
		return -1;
	}

	/* Length validation: must be positive and within bounds */
	if (nlri->length == 0) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Invalid NLRI length: zero-length payload");
		return -1;
	}

	if (nlri->length > BGP_CRYPTO_NLRI_MAX_LENGTH) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Invalid NLRI length: %u exceeds maximum %u",
			  nlri->length, BGP_CRYPTO_NLRI_MAX_LENGTH);
		return -1;
	}

	/* Data pointer validation: must be non-NULL if length > 0 */
	if (nlri->length > 0 && !nlri->data) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Invalid NLRI: length %u but data is NULL",
			  nlri->length);
		return -1;
	}

	return 0;
}

/**
 * bgp_crypto_nlri_decode - Decode NLRI from stream
 *
 * Parses a single crypto_routes NLRI entry from the wire format.
 * Wire format:
 *   - Type (1 byte): uint8_t
 *   - Length (2 bytes): uint16_t network byte order
 *   - Payload (variable): raw bytes
 *
 * Validates:
 *   - Sufficient bytes available in stream
 *   - Length field is positive and reasonable
 *   - Type field is not reserved
 *   - Complete payload is available (no truncation)
 *
 * On error, stream getp position is in undefined state (partial advance
 * may have occurred). Caller should not assume position on error.
 *
 * @param s stream positioned at start of NLRI (reads will advance getp)
 * @param nlri output: decoded NLRI (caller provides allocation)
 * @return 0 on success, -1 on malformed/invalid input
 */
int bgp_crypto_nlri_decode(struct stream *s, struct bgp_crypto_nlri *nlri)
{
	uint16_t length;
	uint8_t type;
	uint8_t *data;
	uint32_t id;

	if (!s || !nlri)
		return -1;

	/* Check minimum header available */
	if (!bgp_crypto_nlri_check_header(s)) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Insufficient data for NLRI header (need %d, have %zu)",
			  BGP_CRYPTO_NLRI_HEADER_SIZE, STREAM_READABLE(s));
		return -1;
	}

	/* Read and validate type field */
	type = stream_getc(s);
	if (type == BGP_CRYPTO_NLRI_TYPE_RESERVED) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Malformed NLRI: reserved type value 0");
		return -1;
	}

	/* Read and validate length field (network byte order) */
	length = stream_getw(s);
	if (length == 0) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Malformed NLRI: zero-length payload");
		return -1;
	}

	if (length > BGP_CRYPTO_NLRI_MAX_LENGTH) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Malformed NLRI: length %u exceeds maximum %u",
			  length, BGP_CRYPTO_NLRI_MAX_LENGTH);
		return -1;
	}

	/* Check that full payload is available */
	if (STREAM_READABLE(s) < length) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Truncated NLRI payload: expected %u bytes, only %zu available",
			  length, STREAM_READABLE(s));
		return -1;
	}

	/* Allocate and read payload data */
	data = XCALLOC(MTYPE_BGP_CRYPTO_NLRI, length);
	if (!data) {
		flog_err(EC_BGP_MEMORY, "[CRYPTO_NLRI] Memory allocation failed for %u byte payload",
			 length);
		return -1;
	}

	if (stream_get(data, s, length) != length) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Failed to read %u byte payload from stream",
			  length);
		XFREE(MTYPE_BGP_CRYPTO_NLRI, data);
		return -1;
	}

	/* Generate unique ID from payload hash (for RIB deduplication) */
	id = 0;
	for (uint16_t i = 0; i < length; i++)
		id = ((id << 5) + id) ^ data[i];  /* hash: id = id*33 ^ byte */

	/* Initialize output NLRI */
	nlri->type = type;
	nlri->length = length;
	nlri->data = data;
	nlri->id = id;

	/* Set synthetic prefix for RIB storage (AF_UNSPEC, /32 using id) */
	nlri->prefix.family = AF_UNSPEC;
	nlri->prefix.prefixlen = 32;
	nlri->prefix.u.val32[0] = id;

	return 0;
}

/**
 * bgp_crypto_nlri_encode - Encode NLRI to stream
 *
 * Writes a single crypto_routes NLRI entry to wire format.
 *
 * Validates:
 *   - Stream has sufficient space
 *   - Type field is valid
 *   - Length is positive and data is available
 *   - Total encoded size is reasonable
 *
 * @param s stream to write to (getp/endp will advance)
 * @param nlri NLRI to encode (must be valid)
 * @return 0 on success, -1 on encoding error
 */
int bgp_crypto_nlri_encode(struct stream *s, const struct bgp_crypto_nlri *nlri)
{
	size_t needed;

	if (!s || !nlri)
		return -1;

	/* Validate NLRI before encoding */
	if (bgp_crypto_nlri_validate(nlri) < 0)
		return -1;

	/* Calculate space needed: 1 byte type + 2 bytes length + payload */
	needed = BGP_CRYPTO_NLRI_HEADER_SIZE + nlri->length;
	if (needed > BGP_CRYPTO_NLRI_MAX_TOTAL_SIZE) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Encoded NLRI size %zu exceeds maximum %u",
			  needed, BGP_CRYPTO_NLRI_MAX_TOTAL_SIZE);
		return -1;
	}

	/* Check stream has space */
	if (stream_get_size(s) - stream_get_endp(s) < needed) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Insufficient stream space for NLRI (need %zu, have %zu)",
			  needed,
			  stream_get_size(s) - stream_get_endp(s));
		return -1;
	}

	/* Write type field (1 byte) */
	stream_putc(s, nlri->type);

	/* Write length field (2 bytes, network byte order) */
	stream_putw(s, nlri->length);

	/* Write payload data */
	if (nlri->length > 0) {
		if (stream_put(s, nlri->data, nlri->length) != nlri->length) {
			flog_warn(EC_BGP_PACKET,
				  "[CRYPTO_NLRI] Failed to write %u byte payload to stream",
				  nlri->length);
			return -1;
		}
	}

	return 0;
}

/**
 * bgp_nlri_parse_crypto_routes - Parse crypto_routes NLRI from UPDATE
 *
 * Entry point for bgp_packet.c UPDATE message processing.
 * Processes all NLRIs in an MP_REACH_NLRI or MP_UNREACH_NLRI block
 * and calls bgp_update() or bgp_withdraw() for each.
 *
 * On success: all valid routes are processed, returns BGP_NLRI_PARSE_OK
 * On error: stops processing, logs warning, returns BGP_NLRI_PARSE_ERROR
 *
 * @param peer peer that sent the UPDATE
 * @param attr route attributes (NULL if withdrawal)
 * @param packet MP_REACH/MP_UNREACH packet block
 * @return BGP_NLRI_PARSE_OK or BGP_NLRI_PARSE_ERROR
 */
int bgp_nlri_parse_crypto_routes(struct peer *peer, struct attr *attr,
				  struct bgp_nlri *packet)
{
	struct stream *s;
	struct bgp_crypto_nlri *nlri;
	struct prefix p;
	struct bgp_dest *dest;
	int ret = BGP_NLRI_PARSE_OK;
	int route_count = 0;

	if (!peer || !peer->bgp || !packet) {
		flog_warn(EC_BGP_PACKET,
			  "[CRYPTO_NLRI] Invalid parameters to parse function");
		return BGP_NLRI_PARSE_ERROR;
	}

	/* Create stream from packet data */
	s = stream_new(packet->length);
	if (!s) {
		flog_err(EC_BGP_MEMORY, "[CRYPTO_NLRI] Failed to allocate stream");
		return BGP_NLRI_PARSE_ERROR;
	}

	/* Copy packet data to stream */
	stream_put(s, packet->nlri, packet->length);
	stream_set_getp(s, 0);

	/* Process each NLRI in the packet */
	while (STREAM_READABLE(s) > 0) {
		nlri = bgp_crypto_nlri_alloc();
		if (!nlri) {
			flog_err(EC_BGP_MEMORY,
				 "[CRYPTO_NLRI] Failed to allocate NLRI structure");
			ret = BGP_NLRI_PARSE_ERROR;
			break;
		}

		/* Decode the NLRI from wire format */
		if (bgp_crypto_nlri_decode(s, nlri) < 0) {
			flog_warn(EC_BGP_PACKET,
				  "%s [Error] Failed to decode crypto_routes NLRI at byte offset %zu",
				  peer->host, stream_get_getp(s));
			bgp_crypto_nlri_free(nlri);
			ret = BGP_NLRI_PARSE_ERROR;
			break;
		}

		/* Create synthetic prefix for RIB storage */
		memset(&p, 0, sizeof(p));
		p.family = AF_UNSPEC;
		p.prefixlen = 32;
		p.u.val32[0] = nlri->id;

		/* Process route: update or withdraw based on attr presence */
		if (attr) {
			/* UPDATE: insert/update route in RIB */
			dest = bgp_afi_node_get(
				peer->bgp->rib[AFI_CRYPTO_ROUTES][SAFI_CRYPTO_ROUTES],
				AFI_CRYPTO_ROUTES, SAFI_CRYPTO_ROUTES, &p, NULL);

			if (!dest) {
				flog_warn(EC_BGP_PACKET,
					  "[CRYPTO_NLRI] Failed to get RIB node for route");
				bgp_crypto_nlri_free(nlri);
				ret = BGP_NLRI_PARSE_ERROR;
				break;
			}

			/* Store NLRI on dest for later retrieval */
			if (dest->crypto_nlri)
				bgp_crypto_nlri_free(dest->crypto_nlri);
			dest->crypto_nlri = nlri;

			bgp_update(peer, &p, 0, attr, packet->afi, packet->safi,
				   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL, NULL, 0,
				   0, NULL, NULL);

			bgp_dest_unlock_node(dest);
		} else {
			/* WITHDRAW: remove route from RIB */
			bgp_withdraw(peer, &p, 0, packet->afi, packet->safi,
				     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL, NULL, 0);

			bgp_crypto_nlri_free(nlri);
		}

		route_count++;

		if (BGP_DEBUG(crypto_routes, CRYPTO_ROUTES))
			zlog_debug(
				"%s processed crypto_routes %s NLRI type=%u length=%u (route %d)",
				peer->host, attr ? "UPDATE" : "WITHDRAW", nlri->type,
				nlri->length, route_count);
	}

	/* Verify complete processing: check for leftover unaligned data */
	if (STREAM_READABLE(s) > 0 && ret == BGP_NLRI_PARSE_OK) {
		flog_warn(EC_BGP_PACKET,
			  "%s [Error] crypto_routes NLRI packet has %zu unprocessed bytes (malformed)",
			  peer->host, STREAM_READABLE(s));
		ret = BGP_NLRI_PARSE_ERROR;
	}

	stream_free(s);

	if (ret == BGP_NLRI_PARSE_OK && BGP_DEBUG(crypto_routes, CRYPTO_ROUTES))
		zlog_debug("%s Successfully processed %d crypto_routes NLRI entries",
			   peer->host, route_count);

	return ret;
}
