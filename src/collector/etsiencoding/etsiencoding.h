/*
 *
 * Copyright (c) 2024 SearchLight Ltd, New Zealand.
 * All rights reserved.
 *
 * This file is part of OpenLI.
 *
 * OpenLI was originally developed by the University of Waikato WAND
 * research group. For further information please see http://www.wand.net.nz/
 *
 * OpenLI is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * OpenLI is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 *
 */

#ifndef OPENLI_ETSIENCODING_H_
#define OPENLI_ETSIENCODING_H_

#include <stdlib.h>
#include <inttypes.h>
#include <libwandder.h>
#include <uthash.h>
#include <libwandder_etsili.h>
#include <openssl/evp.h>


#include "intercept.h"
#include "etsili_core.h"
#include "export_buffer.h"

/* 16 byte block size for AES, and 16 bytes for the IV
 *
 * size = ((input_size + block_size - 1) / block_size) * block_size
 */
#define AES_OUTPUT_SIZE(inpsize) \
    (((inpsize + 16 - 1) / 16) * 16)

typedef struct encoded_encrypt_template {
    uint32_t key;
    uint32_t totallen;
    uint32_t payloadlen;
    uint8_t *start;
    uint8_t *payload;
    uint8_t *payload_type;
} encoded_encrypt_template_t;

enum {
    OPENLI_ENCRYPTED_PAYLOAD_TYPE_UNKNOWN = 1,
    OPENLI_ENCRYPTED_PAYLOAD_TYPE_PART2 = 2,
    OPENLI_ENCRYPTED_PAYLOAD_TYPE_PART3 = 3,
    OPENLI_ENCRYPTED_PAYLOAD_TYPE_PART4 = 4,
    OPENLI_ENCRYPTED_PAYLOAD_TYPE_PART5 = 5,
    OPENLI_ENCRYPTED_PAYLOAD_TYPE_PART6 = 6,
    OPENLI_ENCRYPTED_PAYLOAD_TYPE_PART7 = 7,
    OPENLI_ENCRYPTED_PAYLOAD_TYPE_PART1 = 8
};

enum {
    TEMPLATE_TYPE_IPCC_DIRFROM,
    TEMPLATE_TYPE_IPCC_DIRTO,
    TEMPLATE_TYPE_IPCC_DIROTHER,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_IP_RTP,
    TEMPLATE_TYPE_IPMMCC_DIRTO_IP_RTP,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_IP_RTP,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_IP_MSRP,
    TEMPLATE_TYPE_IPMMCC_DIRTO_IP_MSRP,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_IP_MSRP,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_IP_UDPTL,
    TEMPLATE_TYPE_IPMMCC_DIRTO_IP_UDPTL,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_IP_UDPTL,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_UDP_RTP,
    TEMPLATE_TYPE_IPMMCC_DIRTO_UDP_RTP,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_UDP_RTP,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_UDP_UDPTL,
    TEMPLATE_TYPE_IPMMCC_DIRTO_UDP_UDPTL,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_UDP_UDPTL,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_TCP_MSRP,
    TEMPLATE_TYPE_IPMMCC_DIRTO_TCP_MSRP,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_TCP_MSRP,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_RTP_RTP,
    TEMPLATE_TYPE_IPMMCC_DIRTO_RTP_RTP,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_RTP_RTP,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_MSRP_MSRP,
    TEMPLATE_TYPE_IPMMCC_DIRTO_MSRP_MSRP,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_MSRP_MSRP,

    TEMPLATE_TYPE_IPMMCC_DIRFROM_UDPTL_UDPTL,
    TEMPLATE_TYPE_IPMMCC_DIRTO_UDPTL_UDPTL,
    TEMPLATE_TYPE_IPMMCC_DIROTHER_UDPTL_UDPTL,

    TEMPLATE_TYPE_UMTSCC_DIRFROM,
    TEMPLATE_TYPE_UMTSCC_DIRTO,
    TEMPLATE_TYPE_UMTSCC_DIROTHER,

    TEMPLATE_TYPE_EMAILCC_IP_DIRTO,
    TEMPLATE_TYPE_EMAILCC_APP_DIRTO,
    TEMPLATE_TYPE_EMAILCC_IP_DIRFROM,
    TEMPLATE_TYPE_EMAILCC_APP_DIRFROM,
    TEMPLATE_TYPE_EMAILCC_IP_DIROTHER,
    TEMPLATE_TYPE_EMAILCC_APP_DIROTHER,

    TEMPLATE_TYPE_EPSCC_DIRFROM,
    TEMPLATE_TYPE_EPSCC_DIRTO,
    TEMPLATE_TYPE_EPSCC_DIROTHER,
};


typedef struct encrypt_encode_state {
    uint32_t byte_counter;
    uint32_t byte_startts;
    Pvoid_t saved_encryption_templates;
} encrypt_encode_state_t;

typedef struct encoder_job {
    wandder_encode_job_t *preencoded;
    uint32_t seqno;
    int64_t cin;
    openli_export_recv_t *origreq;
    char *liid;
    char *liid_key;
    char *authcc;
    char *delivcc;
    uint8_t cept_version;
    payload_encryption_method_t encryptmethod;
    uint8_t *encryptkey;
    size_t encryptkey_len;
    char *operatorid;

    openli_timestamp_encoding_fmt_t timefmt;
    openli_liid_format_t liid_format;
} PACKED openli_encoding_job_t;

typedef struct saved_encoding_templates {

    char *key;
    Pvoid_t headers;
    Pvoid_t ccpayloads;
    Pvoid_t iripayloads;

} saved_encoding_templates_t;

void destroy_all_saved_encoding_templates(Pvoid_t tplates);

void encode_ipaddress(wandder_encoder_t *encoder,
		wandder_encode_job_t *precomputed, etsili_ipaddress_t *addr);

int create_preencrypted_message_body(wandder_encoder_t *encoder,
                encrypt_encode_state_t *encrypt,
                openli_encoded_result_t *res,
                encoded_header_template_t *hdr_tplate,
                uint8_t *payloadbody, uint32_t bodylen,
                uint8_t *ipcontents, uint16_t ipclen,
                openli_encoding_job_t *job, uint8_t restype);

int create_etsi_encoded_result(openli_encoded_result_t *res,
        encoded_header_template_t *hdr_tplate,
        uint8_t *body_content, uint32_t bodylen,
        uint8_t *trailing, uint16_t traillen, uint8_t exptype, char *liid);

void etsili_destroy_encrypted_templates(Pvoid_t templates);

int encode_templated_ipmmiri(wandder_encoder_t *encoder,
        encrypt_encode_state_t *encrypt,
        openli_encoding_job_t *job, encoded_header_template_t *hdr_tplate,
        openli_encoded_result_t *res);

int encode_templated_ipmmcc(wandder_encoder_t *encoder,
        encrypt_encode_state_t *encrypt,
        openli_encoding_job_t *job, encoded_header_template_t *hdr_tplate,
        openli_encoded_result_t *res, Pvoid_t *saved_templates);

void encode_etsili_pshdr(wandder_encoder_t *encoder,
        wandder_etsipshdr_data_t *hdrdata, int64_t cin,
        int64_t seqno, struct timeval *tv,
        openli_timestamp_encoding_fmt_t timefmt);

/* defined in gsmsmsiri.c */
int encode_templated_gsmsmsiri(wandder_encoder_t *encoder,
        encrypt_encode_state_t *encrypt,
        openli_encoding_job_t *job, encoded_header_template_t *hdr_tplate,
        openli_encoded_result_t *res);

/* defined in templating.c */

void free_encoded_header_templates(Pvoid_t *headers);
encoded_header_template_t *encode_templated_psheader(
        wandder_encoder_t *encoder, Pvoid_t *headermap,
        wandder_encode_job_t *preencoded, uint32_t seqno,
        struct timeval *tv, int64_t cin, uint32_t cept_version,
        openli_timestamp_encoding_fmt_t timefmt);

encoded_global_template_t *lookup_global_template(Pvoid_t *saved_templates,
        uint32_t key, uint8_t *is_new);
void clear_global_templates(Pvoid_t *saved_templates);

/* defined in tripayload.c */
wandder_encoded_result_t *encode_etsi_keepalive(wandder_encoder_t *encoder,
        wandder_etsipshdr_data_t *hdrdata, int64_t seqno,
        openli_timestamp_encoding_fmt_t timefmt);

wandder_encoded_result_t *encode_etsi_interim_integrity_signature(
        wandder_encoder_t *encoder, openli_proto_msgtype_t msgtype,
        int64_t *inclseqnos, size_t numseqnos,
        openli_integrity_sign_algo_t sign_algo);

wandder_encoded_result_t *encode_etsi_cin_reset(
        wandder_encoder_t *encoder, wandder_encode_job_t *precomputed);

wandder_encoded_result_t *encode_etsi_integrity_check(
        wandder_encoder_t *encoder, wandder_etsipshdr_data_t *hdrdata,
        int64_t cin,
        int64_t self_seqno, openli_integrity_hash_method_t hashmethod,
        openli_integrity_sign_algo_t sign_algo,
        uint32_t datatype, openli_proto_msgtype_t msgtype,
        uint8_t *checkval, unsigned int checkvallen,
        int64_t *inclseqnos, size_t numseqnos,
        openli_timestamp_encoding_fmt_t timefmt);

wandder_encoded_result_t *encode_etsi_segment_flag_body(
        wandder_encoder_t *encoder, wandder_encode_job_t *precomputed,
        uint8_t is_first);

wandder_encoded_result_t *encode_encrypted_etsi_integrity_check(
        wandder_encoder_t *encoder, wandder_etsispec_t *etsidecoder,
        wandder_etsipshdr_data_t *hdrdata,
        encrypt_encode_state_t *encryptstate, EVP_CIPHER_CTX *evp_ctx,
        payload_encryption_method_t encryptmethod, uint8_t *encryptkey,
        size_t encryptkey_len, int64_t cin,
        int64_t self_seqno, openli_integrity_hash_method_t hashmethod,
        openli_integrity_sign_algo_t sign_algo,
        uint32_t checktype, openli_proto_msgtype_t msgtype,
        uint8_t *checkval, unsigned int checkvallen,
        int64_t *inclseqnos, size_t numseqnos,
        openli_timestamp_encoding_fmt_t timefmt);

/* defined in hi1notification.c */
openli_encoded_result_t *encode_etsi_hi1_notification(
        wandder_encoder_t *encoder, hi1_notify_data_t *not_data,
        char *operatorid, char *shortopid,
        openli_timestamp_encoding_fmt_t timefmt,
        encrypt_encode_state_t *encryptstate,
        payload_encryption_method_t encryptmethod,
        uint8_t *encryptkey, uint32_t enckeylen);

/* defined in encryptcontainer.c */
int encrypt_aes_192_cbc(EVP_CIPHER_CTX *ctx, uint8_t *buf, uint16_t buflen,
        uint8_t *dest, uint16_t destlen, uint32_t seqno,
        const uint8_t *encryptkey);

uint8_t *wrap_etsili_preencryption(encrypt_encode_state_t *encrypt,
        payload_encryption_method_t encryptmethod, uint32_t header_len,
        uint8_t *payloadbody, uint32_t bodylen,
        uint8_t *ipcontents, uint16_t ipclen, uint32_t *enclen);

uint8_t *encrypt_payload_container_aes_192_cbc(EVP_CIPHER_CTX *ctx,
        wandder_etsispec_t *etsidecoder, uint8_t *fullrec, uint16_t reclen,
        uint8_t *enckey, size_t enckeylen);

/* defined in encoder_worker.h */
void destroy_encoding_job(openli_encoding_job_t *job, uint8_t free_request);
#endif

// vim: set sw=4 tabstop=4 softtabstop=4 expandtab :
