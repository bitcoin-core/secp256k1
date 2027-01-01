/***********************************************************************
 * Copyright (c) 2025 Fabian Jahr                                      *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FULLAGG_TESTS_IMPL_H
#define SECP256K1_MODULE_FULLAGG_TESTS_IMPL_H

#include <stdlib.h>
#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_extrakeys.h"
#include "../../../include/secp256k1_fullagg.h"

#include "../../scalar.h"
#include "../../field.h"
#include "../../group.h"
#include "../../hash.h"
#include "../../util.h"

#include "vectors.h"

static int create_keypair_and_pk_fullagg(secp256k1_keypair *keypair, secp256k1_xonly_pubkey *pk, const unsigned char *sk) {
    int ret;
    secp256k1_keypair keypair_tmp;
    ret = secp256k1_keypair_create(CTX, &keypair_tmp, sk);
    ret &= secp256k1_keypair_xonly_pub(CTX, pk, NULL, &keypair_tmp);
    if (keypair != NULL) {
        *keypair = keypair_tmp;
    }
    return ret;
}

/* Simple test with three signers */
static void fullagg_simple_test_internal(void) {
    unsigned char sk[3][32];
    secp256k1_keypair keypair[3];
    secp256k1_fullagg_pubnonce pubnonce[3];
    const secp256k1_fullagg_pubnonce *pubnonce_ptr[3];
    secp256k1_fullagg_aggnonce aggnonce;
    unsigned char msg[3][32];
    unsigned char session_secrand[3][32];
    secp256k1_fullagg_secnonce secnonce[3];
    secp256k1_xonly_pubkey pk[3];
    const secp256k1_xonly_pubkey *pk_ptr[3];
    const unsigned char *msg_ptr[3];
    secp256k1_fullagg_partial_sig partial_sig[3];
    const secp256k1_fullagg_partial_sig *partial_sig_ptr[3];
    unsigned char final_sig[64];
    secp256k1_fullagg_session session;
    int i;

    testrand256(msg[0]);
    testrand256(msg[1]);
    testrand256(msg[2]);

    for (i = 0; i < 3; i++) {
        testrand256(sk[i]);
        pk_ptr[i] = &pk[i];
        msg_ptr[i] = msg[i];
        pubnonce_ptr[i] = &pubnonce[i];
        partial_sig_ptr[i] = &partial_sig[i];

        CHECK(create_keypair_and_pk_fullagg(&keypair[i], &pk[i], sk[i]));
    }

    /* Generate nonces */
    for (i = 0; i < 3; i++) {
        testrand256(session_secrand[i]);
        CHECK(secp256k1_fullagg_nonce_gen(CTX, &secnonce[i], &pubnonce[i], session_secrand[i],
                                          sk[i], &pk[i], NULL) == 1);
    }

    /* Aggregate nonces */
    CHECK(secp256k1_fullagg_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 3) == 1);

    /* Initialize session */
    CHECK(secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                         pubnonce_ptr, 3) == 1);

    /* The signers create and verify their partial signatures */
    for (i = 0; i < 3; i++) {
        CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[i], &secnonce[i],
                                             &keypair[i], msg[i], &session, pk_ptr, msg_ptr,
                                             pubnonce_ptr, 3, i) == 1);
        CHECK(secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[i], pubnonce_ptr,
                                                   pk_ptr, msg_ptr, 3, i) == 1);
    }

    /* Aggregate partial signatures */
    CHECK(secp256k1_fullagg_partial_sig_agg(CTX, final_sig, &session, partial_sig_ptr, 3) == 1);

    /* Verify the aggregate signature */
    CHECK(secp256k1_fullagg_verify(CTX, final_sig, pk_ptr, msg_ptr, 3) == 1);
}

/* Test API parameter validation */
static void fullagg_api_tests(void) {
    secp256k1_fullagg_partial_sig partial_sig[2];
    const secp256k1_fullagg_partial_sig *partial_sig_ptr[2];
    secp256k1_fullagg_partial_sig invalid_partial_sig;
    const secp256k1_fullagg_partial_sig *invalid_partial_sig_ptr[2];
    unsigned char partial_sig_ser[32];
    unsigned char sig[64];
    unsigned char sk[2][32];
    secp256k1_keypair keypair[2];
    secp256k1_keypair invalid_keypair;
    unsigned char zeros132[132] = { 0 };
    unsigned char session_secrand[2][32];
    secp256k1_fullagg_secnonce secnonce[2];
    secp256k1_fullagg_pubnonce pubnonce[2];
    const secp256k1_fullagg_pubnonce *pubnonce_ptr[2];
    unsigned char pubnonce_ser[66];
    secp256k1_fullagg_pubnonce invalid_pubnonce;
    const secp256k1_fullagg_pubnonce *invalid_pubnonce_ptr[2];
    secp256k1_fullagg_pubnonce neg_pubnonce;
    secp256k1_fullagg_aggnonce aggnonce;
    unsigned char aggnonce_ser[66];
    secp256k1_fullagg_aggnonce invalid_aggnonce;
    unsigned char msg[2][32];
    const unsigned char *msg_ptr[2];
    secp256k1_fullagg_session session;
    secp256k1_fullagg_session invalid_session;
    secp256k1_xonly_pubkey pk[2];
    const secp256k1_xonly_pubkey *pk_ptr[2];
    secp256k1_xonly_pubkey invalid_pk;
    const secp256k1_xonly_pubkey *invalid_pk_ptr[2];
    int i;

    /* Simulate structs being uninitialized by setting it to 0s. We don't want
     * to produce undefined behavior by actually providing uninitialized
     * structs. */
    memset(&invalid_partial_sig, 0, sizeof(invalid_partial_sig));
    memset(&invalid_keypair, 0, sizeof(invalid_keypair));
    memset(&invalid_pubnonce, 0, sizeof(invalid_pubnonce));
    memset(&invalid_aggnonce, 0, sizeof(invalid_aggnonce));
    memset(&invalid_session, 0, sizeof(invalid_session));
    memset(&invalid_pk, 0, sizeof(invalid_pk));

    for (i = 0; i < 2; i++) {
        pk_ptr[i] = &pk[i];
        invalid_pk_ptr[i] = &pk[i];
        msg_ptr[i] = msg[i];
        pubnonce_ptr[i] = &pubnonce[i];
        invalid_pubnonce_ptr[i] = &pubnonce[i];
        partial_sig_ptr[i] = &partial_sig[i];
        invalid_partial_sig_ptr[i] = &partial_sig[i];
        testrand256(session_secrand[i]);
        testrand256(sk[i]);
        testrand256(msg[i]);
        CHECK(create_keypair_and_pk_fullagg(&keypair[i], &pk[i], sk[i]));
    }
    /* invalid_pk_ptr has a valid public key at index 0 and an invalid one at
     * index 1, which allows testing partial_sign with an invalid public key
     * of the signer and of another signer */
    invalid_pk_ptr[1] = &invalid_pk;
    invalid_pubnonce_ptr[0] = &invalid_pubnonce;
    invalid_partial_sig_ptr[0] = &invalid_partial_sig;

    /* Nonce generation */
    CHECK(secp256k1_fullagg_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0],
                                      sk[0], &pk[0], NULL) == 1);
    /* Check that session_secrand is zeroed */
    CHECK(memcmp(session_secrand[0], zeros132, sizeof(session_secrand[0])) == 0);

    /* session_secrand = 0 is disallowed */
    memset(session_secrand[0], 0, sizeof(session_secrand[0]));
    CHECK(secp256k1_fullagg_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0],
                                      sk[0], &pk[0], NULL) == 0);

    /* Test NULL parameters */
    testrand256(session_secrand[0]);
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen(CTX, NULL, &pubnonce[0], session_secrand[0],
                                                   sk[0], &pk[0], NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen(CTX, &secnonce[0], NULL, session_secrand[0],
                                                   sk[0], &pk[0], NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen(CTX, &secnonce[0], &pubnonce[0], NULL,
                                                   sk[0], &pk[0], NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0],
                                                   sk[0], NULL, NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0],
                                                   sk[0], &invalid_pk, NULL));
    /* Nonce generation requires a context with the generator context built */
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_fullagg_nonce_gen(STATIC_CTX, &secnonce[0], &pubnonce[0], session_secrand[0],
                                                          sk[0], &pk[0], NULL));

    /* Nonce generation with a counter */
    CHECK(secp256k1_fullagg_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], 0, &keypair[0], NULL) == 1);
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen_counter(CTX, NULL, &pubnonce[0], 0, &keypair[0], NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen_counter(CTX, &secnonce[0], NULL, 0, &keypair[0], NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], 0, NULL, NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], 0,
                                                           &invalid_keypair, NULL));
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_fullagg_nonce_gen_counter(STATIC_CTX, &secnonce[0], &pubnonce[0], 0,
                                                                  &keypair[0], NULL));

    /* Generate valid nonces for both signers */
    for (i = 0; i < 2; i++) {
        testrand256(session_secrand[i]);
        CHECK(secp256k1_fullagg_nonce_gen(CTX, &secnonce[i], &pubnonce[i], session_secrand[i],
                                          sk[i], &pk[i], NULL) == 1);
    }

    /* Serialize and parse public nonces */
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_pubnonce_serialize(CTX, NULL, &pubnonce[0]));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_pubnonce_serialize(CTX, pubnonce_ser, NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_pubnonce_serialize(CTX, pubnonce_ser, &invalid_pubnonce));
    CHECK(secp256k1_fullagg_pubnonce_serialize(CTX, pubnonce_ser, &pubnonce[0]) == 1);

    CHECK(secp256k1_fullagg_pubnonce_parse(CTX, &pubnonce[0], pubnonce_ser) == 1);
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_pubnonce_parse(CTX, NULL, pubnonce_ser));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_pubnonce_parse(CTX, &pubnonce[0], NULL));

    /* Create a pubnonce that holds the negation of the R2 of pubnonce[0] */
    pubnonce_ser[33] ^= 1;
    CHECK(secp256k1_fullagg_pubnonce_parse(CTX, &neg_pubnonce, pubnonce_ser) == 1);

    /* Nonce aggregation */
    CHECK(secp256k1_fullagg_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2) == 1);
    /* Check that NULL in array of public nonce pointers is not allowed */
    for (i = 0; i < 2; i++) {
        pubnonce_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2));
        pubnonce_ptr[i] = &pubnonce[i];
    }
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_agg(CTX, NULL, pubnonce_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_agg(CTX, &aggnonce, NULL, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_nonce_agg(CTX, &aggnonce, invalid_pubnonce_ptr, 2));

    /* Serialize and parse aggregate nonces */
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_aggnonce_serialize(CTX, NULL, &aggnonce));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_aggnonce_serialize(CTX, aggnonce_ser, NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_aggnonce_serialize(CTX, aggnonce_ser, &invalid_aggnonce));
    CHECK(secp256k1_fullagg_aggnonce_serialize(CTX, aggnonce_ser, &aggnonce) == 1);

    CHECK(secp256k1_fullagg_aggnonce_parse(CTX, &aggnonce, aggnonce_ser) == 1);
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_aggnonce_parse(CTX, NULL, aggnonce_ser));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_aggnonce_parse(CTX, &aggnonce, NULL));

    /* Session initialization */
    CHECK(secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                         pubnonce_ptr, 2) == 1);
    /* Check that NULL in the arrays of pointers is not allowed */
    for (i = 0; i < 2; i++) {
        pk_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 2));
        pk_ptr[i] = &pk[i];
        msg_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 2));
        msg_ptr[i] = msg[i];
        pubnonce_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 2));
        pubnonce_ptr[i] = &pubnonce[i];
    }
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, NULL, &aggnonce, pk_ptr, msg_ptr,
                                                      pubnonce_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, NULL, pk_ptr, msg_ptr,
                                                      pubnonce_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, NULL, msg_ptr,
                                                      pubnonce_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, NULL,
                                                      pubnonce_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                                      NULL, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                                      pubnonce_ptr, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &invalid_aggnonce, pk_ptr, msg_ptr,
                                                      pubnonce_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, invalid_pk_ptr, msg_ptr,
                                                      pubnonce_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                                      invalid_pubnonce_ptr, 2));

    /* Partial signing requires a context with the generator context built */
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_fullagg_partial_sign(STATIC_CTX, &partial_sig[0], &secnonce[0],
                                                             &keypair[0], msg[0], &session, pk_ptr, msg_ptr,
                                                             pubnonce_ptr, 2, 0));

    /* Test NULL parameters. The argument checks fail before the secnonce is
     * loaded, so that it is not invalidated. */
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, NULL, &secnonce[0], &keypair[0], msg[0],
                                                      &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], NULL, &keypair[0], msg[0],
                                                      &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], NULL, msg[0],
                                                      &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], NULL,
                                                      &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], msg[0],
                                                      NULL, pk_ptr, msg_ptr, pubnonce_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], msg[0],
                                                      &session, NULL, msg_ptr, pubnonce_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], msg[0],
                                                      &session, pk_ptr, NULL, pubnonce_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], msg[0],
                                                      &session, pk_ptr, msg_ptr, NULL, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], msg[0],
                                                      &session, pk_ptr, msg_ptr, pubnonce_ptr, 0, 0));
    for (i = 0; i < 2; i++) {
        pk_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], msg[0],
                                                          &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, 0));
        pk_ptr[i] = &pk[i];
        msg_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], msg[0],
                                                          &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, 0));
        msg_ptr[i] = msg[i];
        pubnonce_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], msg[0],
                                                          &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, 0));
        pubnonce_ptr[i] = &pubnonce[i];
    }

    /* Signing fails if the keypair is invalid */
    {
        secp256k1_fullagg_secnonce secnonce_tmp;
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &invalid_keypair,
                                                          msg[0], &session, pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 2, 0));
    }

    /* Signing fails if the session, a public key or a pubnonce is invalid */
    {
        secp256k1_fullagg_secnonce secnonce_tmp;
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0],
                                                          msg[0], &invalid_session, pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 2, 0));
        /* The public key of the signer is invalid */
        memcpy(&secnonce_tmp, &secnonce[1], sizeof(secnonce_tmp));
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[1], &secnonce_tmp, &keypair[1],
                                                          msg[1], &session, invalid_pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 2, 1));
        /* The public key of the other signer is invalid */
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0],
                                                          msg[0], &session, invalid_pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 2, 0));
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0],
                                                          msg[0], &session, pk_ptr, msg_ptr,
                                                          invalid_pubnonce_ptr, 2, 0));
    }

    /* Signing fails if the secnonce was generated for a different keypair. The
     * keypair's public key is at the signer's position, so that only the
     * secnonce check can fail. */
    {
        secp256k1_fullagg_secnonce secnonce_tmp;
        secp256k1_fullagg_session swapped_session;
        const secp256k1_xonly_pubkey *swapped_pk_ptr[2];
        swapped_pk_ptr[0] = &pk[1];
        swapped_pk_ptr[1] = &pk[0];
        CHECK(secp256k1_fullagg_session_init(CTX, &swapped_session, &aggnonce, swapped_pk_ptr, msg_ptr,
                                             pubnonce_ptr, 2) == 1);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[1],
                                             msg[0], &swapped_session, swapped_pk_ptr, msg_ptr,
                                             pubnonce_ptr, 2, 0) == 0);
    }

    /* n_signers must match the number of signers in the session */
    {
        secp256k1_fullagg_secnonce secnonce_tmp;
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0],
                                                          msg[0], &session, pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 1, 0));
    }

    /* signer_index must be smaller than n_signers */
    {
        secp256k1_fullagg_secnonce secnonce_tmp;
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0],
                                             msg[0], &session, pk_ptr, msg_ptr,
                                             pubnonce_ptr, 2, 2) == 0);
    }

    /* Signing fails if the signer's R2 is not at signer_index. The session is
     * initialized with the same lists, so that only the R2 check can fail. */
    {
        secp256k1_fullagg_secnonce secnonce_tmp;
        secp256k1_fullagg_session swapped_session;
        const secp256k1_fullagg_pubnonce *swapped_pubnonce_ptr[2];
        swapped_pubnonce_ptr[0] = &pubnonce[1];
        swapped_pubnonce_ptr[1] = &pubnonce[0];
        CHECK(secp256k1_fullagg_session_init(CTX, &swapped_session, &aggnonce, pk_ptr, msg_ptr,
                                             swapped_pubnonce_ptr, 2) == 1);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0],
                                             msg[0], &swapped_session, pk_ptr, msg_ptr,
                                             swapped_pubnonce_ptr, 2, 0) == 0);
    }

    /* Signing fails if the pubnonce at signer_index holds the negation of the
     * signer's R2. The session is initialized with the same lists, so that
     * only the R2 check can fail. */
    {
        secp256k1_fullagg_secnonce secnonce_tmp;
        secp256k1_fullagg_session neg_session;
        const secp256k1_fullagg_pubnonce *neg_pubnonce_ptr[2];
        neg_pubnonce_ptr[0] = &neg_pubnonce;
        neg_pubnonce_ptr[1] = &pubnonce[1];
        CHECK(secp256k1_fullagg_session_init(CTX, &neg_session, &aggnonce, pk_ptr, msg_ptr,
                                             neg_pubnonce_ptr, 2) == 1);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0],
                                             msg[0], &neg_session, pk_ptr, msg_ptr,
                                             neg_pubnonce_ptr, 2, 0) == 0);
    }

    /* Signing fails if the lists differ from those the session was
     * initialized with */
    {
        secp256k1_fullagg_secnonce secnonce_tmp;
        unsigned char other_msg[32];
        const unsigned char *wrong_msg_ptr[2];
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        memcpy(other_msg, msg[1], 32);
        other_msg[0] ^= 1;
        wrong_msg_ptr[0] = msg[0];
        wrong_msg_ptr[1] = other_msg;
        CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0],
                                             msg[0], &session, pk_ptr, wrong_msg_ptr,
                                             pubnonce_ptr, 2, 0) == 0);
    }

    /* Partial signing */
    for (i = 0; i < 2; i++) {
        secp256k1_fullagg_secnonce secnonce_tmp;
        memcpy(&secnonce_tmp, &secnonce[i], sizeof(secnonce_tmp));
        CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[i], &secnonce_tmp, &keypair[i],
                                             msg[i], &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, i) == 1);
        /* The secnonce is set to 0 and following signing attempts fail */
        CHECK(memcmp(&secnonce_tmp, zeros132, sizeof(secnonce_tmp)) == 0);
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig[i], &secnonce_tmp,
                                                          &keypair[i], msg[i], &session, pk_ptr, msg_ptr,
                                                          pubnonce_ptr, 2, i));
    }

    /** Serialize and parse partial signatures **/
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_serialize(CTX, NULL, &partial_sig[0]));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_serialize(CTX, partial_sig_ser, NULL));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_serialize(CTX, partial_sig_ser, &invalid_partial_sig));
    CHECK(secp256k1_fullagg_partial_sig_serialize(CTX, partial_sig_ser, &partial_sig[0]) == 1);

    CHECK(secp256k1_fullagg_partial_sig_parse(CTX, &partial_sig[0], partial_sig_ser) == 1);
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_parse(CTX, NULL, partial_sig_ser));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_parse(CTX, &partial_sig[0], NULL));

    /** Partial signature verification **/
    CHECK(secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], pubnonce_ptr, pk_ptr,
                                               msg_ptr, 2, 0) == 1);
    CHECK(secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[1], pubnonce_ptr, pk_ptr,
                                               msg_ptr, 2, 1) == 1);
    /* Check that NULL in the arrays of pointers is not allowed */
    for (i = 0; i < 2; i++) {
        pubnonce_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], pubnonce_ptr, pk_ptr,
                                                                msg_ptr, 2, 0));
        pubnonce_ptr[i] = &pubnonce[i];
        pk_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], pubnonce_ptr, pk_ptr,
                                                                msg_ptr, 2, 0));
        pk_ptr[i] = &pk[i];
        msg_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], pubnonce_ptr, pk_ptr,
                                                                msg_ptr, 2, 0));
        msg_ptr[i] = msg[i];
    }
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, NULL, pubnonce_ptr, pk_ptr,
                                                            msg_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], NULL, pk_ptr,
                                                            msg_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], pubnonce_ptr, NULL,
                                                            msg_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], pubnonce_ptr, pk_ptr,
                                                            NULL, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], pubnonce_ptr, pk_ptr,
                                                            msg_ptr, 0, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &invalid_partial_sig, pubnonce_ptr, pk_ptr,
                                                            msg_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], invalid_pubnonce_ptr, pk_ptr,
                                                            msg_ptr, 2, 0));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], pubnonce_ptr, invalid_pk_ptr,
                                                            msg_ptr, 2, 0));
    /* Verification fails if the R2 of the pubnonces sum to the point at
     * infinity */
    {
        const secp256k1_fullagg_pubnonce *inf_pubnonce_ptr[2];
        inf_pubnonce_ptr[0] = &pubnonce[0];
        inf_pubnonce_ptr[1] = &neg_pubnonce;
        CHECK(secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[0], inf_pubnonce_ptr, pk_ptr,
                                                   msg_ptr, 2, 0) == 0);
    }

    /** Signature aggregation **/
    CHECK(secp256k1_fullagg_partial_sig_agg(CTX, sig, &session, partial_sig_ptr, 2) == 1);
    /* Check that NULL in array of partial signature pointers is not allowed */
    for (i = 0; i < 2; i++) {
        partial_sig_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_agg(CTX, sig, &session, partial_sig_ptr, 2));
        partial_sig_ptr[i] = &partial_sig[i];
    }
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_agg(CTX, NULL, &session, partial_sig_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_agg(CTX, sig, NULL, partial_sig_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_agg(CTX, sig, &invalid_session, partial_sig_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_agg(CTX, sig, &session, NULL, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_agg(CTX, sig, &session, invalid_partial_sig_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_agg(CTX, sig, &session, partial_sig_ptr, 0));
    /* The number of partial signatures must match the number of signers in
     * the session */
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sig_agg(CTX, sig, &session, partial_sig_ptr, 1));

    /** Verification **/
    CHECK(secp256k1_fullagg_verify(CTX, sig, pk_ptr, msg_ptr, 2) == 1);
    /* Check that NULL in the arrays of pointers is not allowed */
    for (i = 0; i < 2; i++) {
        pk_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_verify(CTX, sig, pk_ptr, msg_ptr, 2));
        pk_ptr[i] = &pk[i];
        msg_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp256k1_fullagg_verify(CTX, sig, pk_ptr, msg_ptr, 2));
        msg_ptr[i] = msg[i];
    }
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_verify(CTX, NULL, pk_ptr, msg_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_verify(CTX, sig, NULL, msg_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_verify(CTX, sig, invalid_pk_ptr, msg_ptr, 2));
    CHECK_ILLEGAL(CTX, secp256k1_fullagg_verify(CTX, sig, pk_ptr, NULL, 2));
    CHECK(secp256k1_fullagg_verify(CTX, sig, pk_ptr, msg_ptr, 0) == 0);
    CHECK(secp256k1_fullagg_verify(CTX, sig, NULL, NULL, 0) == 0);
    /* Verification fails if r is not smaller than the field size */
    memset(sig, 0xff, 32);
    CHECK(secp256k1_fullagg_verify(CTX, sig, pk_ptr, msg_ptr, 2) == 0);
}

/* Test with counter-based nonce generation */
static void fullagg_nonce_gen_counter_test(void) {
    unsigned char sk[2][32];
    secp256k1_keypair keypair[2];
    secp256k1_xonly_pubkey pk[2];
    const secp256k1_xonly_pubkey *pk_ptr[2];
    secp256k1_fullagg_pubnonce pubnonce[2];
    const secp256k1_fullagg_pubnonce *pubnonce_ptr[2];
    secp256k1_fullagg_aggnonce aggnonce;
    secp256k1_fullagg_secnonce secnonce[2];
    secp256k1_fullagg_session session;
    secp256k1_fullagg_partial_sig partial_sig[2];
    const secp256k1_fullagg_partial_sig *partial_sig_ptr[2];
    unsigned char msg[2][32];
    const unsigned char *msg_ptr[2];
    unsigned char final_sig[64];
    uint64_t nonrepeating_cnt = 0;
    int i;

    for (i = 0; i < 2; i++) {
        testrand256(sk[i]);
        testrand256(msg[i]);
        CHECK(create_keypair_and_pk_fullagg(&keypair[i], &pk[i], sk[i]));
        pk_ptr[i] = &pk[i];
        msg_ptr[i] = msg[i];
        pubnonce_ptr[i] = &pubnonce[i];
        partial_sig_ptr[i] = &partial_sig[i];
    }

    /* Generate nonces using counter */
    for (i = 0; i < 2; i++) {
        CHECK(secp256k1_fullagg_nonce_gen_counter(CTX, &secnonce[i], &pubnonce[i],
                                                  nonrepeating_cnt + i, &keypair[i],
                                                  NULL) == 1);
    }

    /* Complete the protocol */
    CHECK(secp256k1_fullagg_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2) == 1);
    CHECK(secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                         pubnonce_ptr, 2) == 1);

    for (i = 0; i < 2; i++) {
        CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[i], &secnonce[i], &keypair[i],
                                             msg[i], &session, pk_ptr, msg_ptr, pubnonce_ptr, 2, i) == 1);
    }

    CHECK(secp256k1_fullagg_partial_sig_agg(CTX, final_sig, &session, partial_sig_ptr, 2) == 1);
    CHECK(secp256k1_fullagg_verify(CTX, final_sig, pk_ptr, msg_ptr, 2) == 1);
}

/* Test serialization round-trip */
static void fullagg_serialization_test(void) {
    secp256k1_fullagg_pubnonce pubnonce, pubnonce2;
    secp256k1_fullagg_aggnonce aggnonce, aggnonce2;
    secp256k1_fullagg_partial_sig partial_sig, partial_sig2;
    unsigned char pubnonce_ser[66];
    unsigned char aggnonce_ser[66];
    unsigned char partial_sig_ser[32];
    unsigned char session_secrand[32];
    unsigned char sk[32];
    secp256k1_xonly_pubkey pk;
    secp256k1_fullagg_secnonce secnonce;
    secp256k1_scalar s;
    const secp256k1_fullagg_pubnonce *pubnonce_ptr;

    testrand256(sk);
    testrand256(session_secrand);
    CHECK(create_keypair_and_pk_fullagg(NULL, &pk, sk));

    /* Test pubnonce serialization */
    CHECK(secp256k1_fullagg_nonce_gen(CTX, &secnonce, &pubnonce, session_secrand,
                                      sk, &pk, NULL) == 1);
    CHECK(secp256k1_fullagg_pubnonce_serialize(CTX, pubnonce_ser, &pubnonce) == 1);
    CHECK(secp256k1_fullagg_pubnonce_parse(CTX, &pubnonce2, pubnonce_ser) == 1);
    CHECK(memcmp(&pubnonce, &pubnonce2, sizeof(pubnonce)) == 0);

    /* Test aggnonce serialization */
    pubnonce_ptr = &pubnonce;
    CHECK(secp256k1_fullagg_nonce_agg(CTX, &aggnonce, &pubnonce_ptr, 1) == 1);
    CHECK(secp256k1_fullagg_aggnonce_serialize(CTX, aggnonce_ser, &aggnonce) == 1);
    CHECK(secp256k1_fullagg_aggnonce_parse(CTX, &aggnonce2, aggnonce_ser) == 1);
    CHECK(memcmp(&aggnonce, &aggnonce2, sizeof(aggnonce)) == 0);

    /* Test partial_sig serialization */
    testutil_random_scalar_order_test(&s);
    secp256k1_fullagg_partial_sig_save(&partial_sig, &s);
    CHECK(secp256k1_fullagg_partial_sig_serialize(CTX, partial_sig_ser, &partial_sig) == 1);
    CHECK(secp256k1_fullagg_partial_sig_parse(CTX, &partial_sig2, partial_sig_ser) == 1);
    CHECK(memcmp(&partial_sig, &partial_sig2, sizeof(partial_sig)) == 0);
}

/* Writes a test vector secnonce (two secret nonce scalars) into a secnonce
 * object */
static void fullagg_test_set_secnonce(secp256k1_fullagg_secnonce *secnonce, const unsigned char *secnonce64, const secp256k1_xonly_pubkey *pubkey) {
    secp256k1_ge pk;
    secp256k1_scalar k[2];

    secp256k1_scalar_set_b32(&k[0], &secnonce64[0], NULL);
    secp256k1_scalar_set_b32(&k[1], &secnonce64[32], NULL);
    CHECK(secp256k1_xonly_pubkey_load(CTX, &pk, pubkey));
    secp256k1_fullagg_secnonce_save(secnonce, k, &pk);
}

/* Computes the pubnonce (R1_i, R2_i) = (k1_i*G, k2_i*G) corresponding to a
 * test vector secnonce */
static void fullagg_test_pubnonce_from_secnonce(secp256k1_fullagg_pubnonce *pubnonce, const unsigned char *secnonce64) {
    unsigned char pubnonce_ser[66];
    secp256k1_pubkey tmp;
    int i;

    for (i = 0; i < 2; i++) {
        size_t len = 33;
        CHECK(secp256k1_ec_pubkey_create(CTX, &tmp, &secnonce64[32*i]));
        CHECK(secp256k1_ec_pubkey_serialize(CTX, &pubnonce_ser[33*i], &len, &tmp, SECP256K1_EC_COMPRESSED));
    }
    CHECK(secp256k1_fullagg_pubnonce_parse(CTX, pubnonce, pubnonce_ser));
}

static void fullagg_test_vectors_sign(void) {
    size_t i, j;

    for (i = 0; i < ARRAY_SIZE(fullagg_sign_cases); i++) {
        const struct fullagg_sign_case *c = &fullagg_sign_cases[i];
        secp256k1_keypair keypair[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_xonly_pubkey pk[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_xonly_pubkey *pk_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        const unsigned char *msg_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_fullagg_pubnonce pubnonce[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_fullagg_pubnonce *pubnonce_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_fullagg_partial_sig partial_sig[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_fullagg_partial_sig *partial_sig_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_fullagg_aggnonce aggnonce;
        unsigned char aggnonce_ser[66];
        secp256k1_fullagg_session session;
        unsigned char sig[64];

        for (j = 0; j < c->n_signers; j++) {
            CHECK(create_keypair_and_pk_fullagg(&keypair[j], &pk[j], c->sks[j]));
            fullagg_test_pubnonce_from_secnonce(&pubnonce[j], c->secnonces[j]);
            pk_ptr[j] = &pk[j];
            msg_ptr[j] = c->msgs[j];
            pubnonce_ptr[j] = &pubnonce[j];
            partial_sig_ptr[j] = &partial_sig[j];
        }

        CHECK(secp256k1_fullagg_nonce_agg(CTX, &aggnonce, pubnonce_ptr, c->n_signers));
        CHECK(secp256k1_fullagg_aggnonce_serialize(CTX, aggnonce_ser, &aggnonce));
        CHECK(memcmp(aggnonce_ser, c->expected_aggnonce, sizeof(aggnonce_ser)) == 0);

        CHECK(secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                             pubnonce_ptr, c->n_signers));

        for (j = 0; j < c->n_signers; j++) {
            unsigned char psig_ser[32];
            secp256k1_fullagg_secnonce secnonce;

            fullagg_test_set_secnonce(&secnonce, c->secnonces[j], &pk[j]);
            CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig[j], &secnonce, &keypair[j],
                                                 c->msgs[j], &session, pk_ptr, msg_ptr, pubnonce_ptr,
                                                 c->n_signers, j));
            CHECK(secp256k1_fullagg_partial_sig_serialize(CTX, psig_ser, &partial_sig[j]));
            CHECK(memcmp(psig_ser, c->expected_psigs[j], sizeof(psig_ser)) == 0);
            CHECK(secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig[j], pubnonce_ptr, pk_ptr,
                                                       msg_ptr, c->n_signers, j));
        }

        CHECK(secp256k1_fullagg_partial_sig_agg(CTX, sig, &session, partial_sig_ptr, c->n_signers));
        CHECK(memcmp(sig, c->expected_sig, sizeof(sig)) == 0);
        CHECK(secp256k1_fullagg_verify(CTX, sig, pk_ptr, msg_ptr, c->n_signers));
    }
}

static int fullagg_test_nonce66_is_valid(const unsigned char *nonce66) {
    secp256k1_pubkey tmp;
    return secp256k1_ec_pubkey_parse(CTX, &tmp, &nonce66[0], 33)
        && secp256k1_ec_pubkey_parse(CTX, &tmp, &nonce66[33], 33);
}

static void fullagg_test_vectors_nonce_gen(void) {
    /* The public key is not an input to the nonce derivation, so the cases
     * without a secret key can use any valid key. */
    static const unsigned char other_sk[32] = { 1 };
    size_t i;

    for (i = 0; i < ARRAY_SIZE(fullagg_nonce_gen_cases); i++) {
        const struct fullagg_nonce_gen_case *c = &fullagg_nonce_gen_cases[i];
        unsigned char session_secrand32[32];
        secp256k1_xonly_pubkey pk;
        secp256k1_fullagg_secnonce secnonce;
        secp256k1_fullagg_pubnonce pubnonce;
        unsigned char pubnonce66[66];
        const unsigned char *sk = NULL;
        const unsigned char *extra_in = NULL;

        memcpy(session_secrand32, c->rand_, sizeof(session_secrand32));
        if (c->has_sk) {
            sk = c->sk;
        }
        if (c->has_extra_in) {
            extra_in = c->extra_in;
        }
        CHECK(create_keypair_and_pk_fullagg(NULL, &pk, c->has_sk ? c->sk : other_sk));
        CHECK(secp256k1_fullagg_nonce_gen(CTX, &secnonce, &pubnonce, session_secrand32, sk, &pk, extra_in) == 1);
        CHECK(memcmp(&secnonce.data[4], c->expected_secnonce, sizeof(c->expected_secnonce)) == 0);
        CHECK(secp256k1_fullagg_pubnonce_serialize(CTX, pubnonce66, &pubnonce));
        CHECK(memcmp(pubnonce66, c->expected_pubnonce, sizeof(pubnonce66)) == 0);
    }
}

static void fullagg_test_vectors_nonce_agg(void) {
    size_t i, j;

    for (i = 0; i < ARRAY_SIZE(fullagg_nonce_agg_cases); i++) {
        const struct fullagg_nonce_agg_case *c = &fullagg_nonce_agg_cases[i];
        secp256k1_fullagg_pubnonce pubnonce[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_fullagg_pubnonce *pubnonce_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_fullagg_aggnonce aggnonce;
        unsigned char aggnonce66[66];
        int parse_ok = 1;

        for (j = 0; j < c->n_signers; j++) {
            int valid = fullagg_test_nonce66_is_valid(c->pubnonces[j]);
            CHECK(secp256k1_fullagg_pubnonce_parse(CTX, &pubnonce[j], c->pubnonces[j]) == valid);
            parse_ok &= valid;
            pubnonce_ptr[j] = &pubnonce[j];
        }
        /* A public nonce with an invalid point fails to parse */
        if (!parse_ok) {
            CHECK(!c->expected);
            continue;
        }
        CHECK(secp256k1_fullagg_nonce_agg(CTX, &aggnonce, pubnonce_ptr, c->n_signers) == c->expected);
        if (!c->expected) {
            continue;
        }
        CHECK(secp256k1_fullagg_aggnonce_serialize(CTX, aggnonce66, &aggnonce));
        CHECK(memcmp(aggnonce66, c->expected_aggnonce, sizeof(aggnonce66)) == 0);
    }
}

static void fullagg_test_vectors_sign_error(void) {
    size_t i, j;

    for (i = 0; i < ARRAY_SIZE(fullagg_sign_error_cases); i++) {
        const struct fullagg_sign_error_case *c = &fullagg_sign_error_cases[i];
        secp256k1_keypair keypair;
        secp256k1_xonly_pubkey signer_pk;
        secp256k1_xonly_pubkey pk[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_xonly_pubkey *pk_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        const unsigned char *msg_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_fullagg_pubnonce pubnonce[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_fullagg_pubnonce *pubnonce_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_fullagg_aggnonce aggnonce;
        secp256k1_fullagg_session session;
        secp256k1_fullagg_secnonce secnonce;
        secp256k1_fullagg_partial_sig partial_sig;
        int expected;

        /* An invalid secret key fails to create a keypair */
        expected = secp256k1_ec_seckey_verify(CTX, c->sk);
        CHECK(secp256k1_keypair_create(CTX, &keypair, c->sk) == expected);
        if (!expected) {
            continue;
        }
        CHECK(secp256k1_keypair_xonly_pub(CTX, &signer_pk, NULL, &keypair));
        for (j = 0; j < c->n_signers; j++) {
            CHECK(secp256k1_xonly_pubkey_parse(CTX, &pk[j], c->pubkeys[j]));
            CHECK(secp256k1_fullagg_pubnonce_parse(CTX, &pubnonce[j], c->pubnonces[j]));
            pk_ptr[j] = &pk[j];
            msg_ptr[j] = c->msgs[j];
            pubnonce_ptr[j] = &pubnonce[j];
        }

        /* An aggregate nonce with an invalid point fails to parse */
        expected = fullagg_test_nonce66_is_valid(c->aggnonce);
        CHECK(secp256k1_fullagg_aggnonce_parse(CTX, &aggnonce, c->aggnonce) == expected);
        if (!expected) {
            continue;
        }
        CHECK(secp256k1_fullagg_session_init(CTX, &session, &aggnonce, pk_ptr, msg_ptr,
                                             pubnonce_ptr, c->n_signers));

        /* The signer's slot is index 0 in all sign error vectors. Signing
         * must fail. */
        fullagg_test_set_secnonce(&secnonce, c->secnonce, &signer_pk);
        if (secp256k1_is_zero_array(c->secnonce, sizeof(c->secnonce))) {
            CHECK_ILLEGAL(CTX, secp256k1_fullagg_partial_sign(CTX, &partial_sig, &secnonce, &keypair,
                                                              c->msg, &session, pk_ptr, msg_ptr, pubnonce_ptr,
                                                              c->n_signers, 0));
        } else {
            CHECK(secp256k1_fullagg_partial_sign(CTX, &partial_sig, &secnonce, &keypair,
                                                 c->msg, &session, pk_ptr, msg_ptr, pubnonce_ptr,
                                                 c->n_signers, 0) == 0);
        }
    }
}

static void fullagg_test_vectors_verify(void) {
    size_t i, j;

    for (i = 0; i < ARRAY_SIZE(fullagg_verify_cases); i++) {
        const struct fullagg_verify_case *c = &fullagg_verify_cases[i];
        secp256k1_xonly_pubkey pk[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_xonly_pubkey *pk_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        const unsigned char *msg_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        int parse_ok = 1;

        for (j = 0; j < c->n_signers; j++) {
            parse_ok &= secp256k1_xonly_pubkey_parse(CTX, &pk[j], c->pubkeys[j]);
            pk_ptr[j] = &pk[j];
            msg_ptr[j] = c->msgs[j];
        }
        /* A public key that is not on the curve fails to parse */
        if (!parse_ok) {
            CHECK(!c->expected);
            continue;
        }
        CHECK(secp256k1_fullagg_verify(CTX, c->sig, pk_ptr, msg_ptr, c->n_signers) == c->expected);
    }
}

static void fullagg_test_vectors_partial_sig_verify(void) {
    size_t i, j;

    for (i = 0; i < ARRAY_SIZE(fullagg_partial_sig_verify_cases); i++) {
        const struct fullagg_partial_sig_verify_case *c = &fullagg_partial_sig_verify_cases[i];
        secp256k1_xonly_pubkey pk[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_xonly_pubkey *pk_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        const unsigned char *msg_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_fullagg_pubnonce pubnonce[FULLAGG_VECTORS_MAX_SIGNERS];
        const secp256k1_fullagg_pubnonce *pubnonce_ptr[FULLAGG_VECTORS_MAX_SIGNERS];
        secp256k1_fullagg_partial_sig partial_sig;

        for (j = 0; j < c->n_signers; j++) {
            CHECK(secp256k1_xonly_pubkey_parse(CTX, &pk[j], c->pubkeys[j]));
            CHECK(secp256k1_fullagg_pubnonce_parse(CTX, &pubnonce[j], c->pubnonces[j]));
            pk_ptr[j] = &pk[j];
            msg_ptr[j] = c->msgs[j];
            pubnonce_ptr[j] = &pubnonce[j];
        }

        /* A partial signature that is not less than the group order fails to
         * parse */
        if (!secp256k1_fullagg_partial_sig_parse(CTX, &partial_sig, c->psig)) {
            CHECK(!c->expected);
            continue;
        }
        CHECK(secp256k1_fullagg_partial_sig_verify(CTX, &partial_sig, pubnonce_ptr, pk_ptr,
                                                   msg_ptr, c->n_signers, c->signer_index) == c->expected);
    }
}

static void fullagg_test_vectors_tweak(void) {
    size_t i;

    for (i = 0; i < ARRAY_SIZE(fullagg_tweak_cases); i++) {
        const struct fullagg_tweak_case *c = &fullagg_tweak_cases[i];
        unsigned char sk[32];
        unsigned char pk_ser[33];
        size_t len = 33;
        secp256k1_pubkey pk;

        if (c->is_xonly) {
            secp256k1_keypair keypair;
            CHECK(secp256k1_keypair_create(CTX, &keypair, c->sk));
            CHECK(secp256k1_keypair_xonly_tweak_add(CTX, &keypair, c->tweak) == c->expected);
            if (!c->expected) {
                continue;
            }
            CHECK(secp256k1_keypair_sec(CTX, sk, &keypair));
            CHECK(secp256k1_keypair_pub(CTX, &pk, &keypair));
        } else {
            memcpy(sk, c->sk, sizeof(sk));
            CHECK(secp256k1_ec_seckey_tweak_add(CTX, sk, c->tweak) == c->expected);
            if (!c->expected) {
                continue;
            }
            CHECK(secp256k1_ec_pubkey_create(CTX, &pk, sk));
        }
        CHECK(memcmp(sk, c->expected_sk, sizeof(sk)) == 0);
        CHECK(secp256k1_ec_pubkey_serialize(CTX, pk_ser, &len, &pk, SECP256K1_EC_COMPRESSED));
        CHECK(memcmp(pk_ser, c->expected_pk, sizeof(pk_ser)) == 0);
    }
}

/* Checks that the tagged hashes initialized with fixed midstates have the
 * expected state (i.e. the hardcoded midstates match the BIP0459 tags). */
static void fullagg_sha256_tag_test(void) {
    secp256k1_sha256 sha;
    const secp256k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    {
        /* "BIP0459/aux" */
        static const unsigned char tag[] = { 'B', 'I', 'P', '0', '4', '5', '9', '/', 'a', 'u', 'x' };
        secp256k1_fullagg_sha256_tagged_aux(&sha);
        test_sha256_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "BIP0459/nonce" */
        static const unsigned char tag[] = { 'B', 'I', 'P', '0', '4', '5', '9', '/', 'n', 'o', 'n', 'c', 'e' };
        secp256k1_fullagg_sha256_tagged_nonce(&sha);
        test_sha256_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "BIP0459/noncecoef" */
        static const unsigned char tag[] = { 'B', 'I', 'P', '0', '4', '5', '9', '/', 'n', 'o', 'n', 'c', 'e', 'c', 'o', 'e', 'f' };
        secp256k1_fullagg_sha256_tagged_noncecoef(&sha);
        test_sha256_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "BIP0459/sig" */
        static const unsigned char tag[] = { 'B', 'I', 'P', '0', '4', '5', '9', '/', 's', 'i', 'g' };
        secp256k1_fullagg_sha256_tagged_sig(&sha);
        test_sha256_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
}

/* --- Test registry --- */
REPEAT_TEST(fullagg_simple_test)

static const struct tf_test_entry tests_fullagg[] = {
    CASE1(fullagg_simple_test),
    CASE1(fullagg_api_tests),
    CASE1(fullagg_nonce_gen_counter_test),
    CASE1(fullagg_serialization_test),
    CASE1(fullagg_sha256_tag_test),
    CASE1(fullagg_test_vectors_nonce_gen),
    CASE1(fullagg_test_vectors_nonce_agg),
    CASE1(fullagg_test_vectors_sign),
    CASE1(fullagg_test_vectors_sign_error),
    CASE1(fullagg_test_vectors_verify),
    CASE1(fullagg_test_vectors_partial_sig_verify),
    CASE1(fullagg_test_vectors_tweak),
};

#endif /* SECP256K1_MODULE_FULLAGG_TESTS_IMPL_H */
