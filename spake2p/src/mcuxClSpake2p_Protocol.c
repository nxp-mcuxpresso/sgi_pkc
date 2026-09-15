/*--------------------------------------------------------------------------*/
/* Copyright 2026 NXP                                                       */
/*                                                                          */
/* SPDX-License-Identifier: BSD-3-Clause                                    */
/*                                                                          */
/* Redistribution and use in source and binary forms, with or without       */
/* modification, are permitted provided that the following conditions are   */
/* met:                                                                     */
/*                                                                          */
/* 1. Redistributions of source code must retain the above copyright        */
/*    notice, this list of conditions and the following disclaimer.         */
/*                                                                          */
/* 2. Redistributions in binary form must reproduce the above copyright     */
/*    notice, this list of conditions and the following disclaimer in the   */
/*    documentation and/or other materials provided with the distribution.  */
/*                                                                          */
/* 3. Neither the name of the copyright holder nor the names of its         */
/*    contributors may be used to endorse or promote products derived from  */
/*    this software without specific prior written permission.              */
/*                                                                          */
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS  */
/* IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED    */
/* TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A          */
/* PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT       */
/* HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,   */
/* SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED */
/* TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR   */
/* PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF   */
/* LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS       */
/* SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.             */
/*--------------------------------------------------------------------------*/

/**
 * @file  mcuxClSpake2p_Protocol.c
 * @brief SPAKE2+ protocol setup and key exchange: mcuxClSpake2p_init,
 *        mcuxClSpake2p_setContext, mcuxClSpake2p_setIdentity,
 *        mcuxClSpake2p_generateShare, mcuxClSpake2p_processShare and
 *        mcuxClSpake2p_abort.
 *
 * Implements the setup and key-share exchange steps of [RFC9383] section 3.3,
 * [MATTER] section 4.13.1.2 (Pake1 / Pake2 up to the point where the shares
 * are exchanged) and [CCC] section 18.1 ("Execution").
 *
 * @attention mcuxClSpake2p_generateConfirm, mcuxClSpake2p_verifyConfirm and
 *            mcuxClSpake2p_getSharedKey are implemented in
 *            mcuxClSpake2p_KeySchedule.c, not in this file, because they
 *            share the transcript/KDF machinery with that file's helpers.
 */

#include <stddef.h>
#include <stdint.h>

#include <mcuxClCore_Platform.h>
#include <mcuxClSession_Types.h>
#include <mcuxClMemory.h>
#include <mcuxCsslAnalysis.h>
#include <mcuxCsslFlowProtection.h>
#include <mcuxCsslParamIntegrity.h>
#include <mcuxCsslMemory_Copy.h>
#include <mcuxCsslMemory_SecureCompare.h>
#include <mcuxCsslMemory_Constants.h>
#include <mcuxClBuffer.h>
#include <mcuxClEcc.h>
#include <mcuxClKey.h>

#include <mcuxClSpake2p.h>
#include <internal/mcuxClSpake2p_Internal.h>
#include "mcuxClSpake2p_Types.h"


/**********************************************************/
/* Setup                                                  */
/**********************************************************/

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_init)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_init(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Variant_t variant,
    mcuxClSpake2p_Role_t role,
    const uint8_t *pKeyBlob,
    uint32_t keyBlobLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_init);

    if (session == NULL || pCtx == NULL || pKeyBlob == NULL)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_init, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    bool isInvalidVariant = true
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_MATTER)
        && (variant != MCUXCLSPAKE2P_VARIANT_MATTER)
#endif
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_CCC)
        && (variant != MCUXCLSPAKE2P_VARIANT_CCC)
#endif
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_RFC9383)
        && (variant != MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256)
        && (variant != MCUXCLSPAKE2P_VARIANT_RFC9383_CMAC_AES128)
#endif
    ;
    if (isInvalidVariant)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_init, MCUXCLSPAKE2P_STATUS_NOT_SUPPORTED);
    }

    /* Zeroize the context. */
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));

    pCtx->variant = variant;
    pCtx->role    = role;

    /* Classify and check whether its size matches role. */
    mcuxClSpake2p_BlobKind_t blobKind;
    MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_init, mcuxClSpake2p_classifyKeyBlob,
        mcuxClSpake2p_classifyKeyBlob(role, keyBlobLen, &blobKind));

    /* Validate everything directly in the caller's blob; the secrets are copied into pCtx only after all checks
     * passed, so that no failing path leaves w0/w1/L behind in the context. */

    /* Validate w0 */
    MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(w0Key);
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_init, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
        mcuxClKey_init(session, w0Key, mcuxClKey_Type_WeierECC_NIST_P256_Priv, MCUXCLSPAKE2P_BLOB_W0(pKeyBlob), sizeof(pCtx->w0)));
    MCUXCLSPAKE2P_STEP_LIB_MAP_OR_EXIT(mcuxClSpake2p_init, mcuxClKey_validate,
        mcuxClKey_validate(session, mcuxClKey_Validation_WeierECC_PrivateKey, w0Key),
        (MCUXCLKEY_STATUS_VALIDATION_PASSED == _stepResult) ? MCUXCLSPAKE2P_STATUS_OK : MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);

    switch (blobKind)
    {
        case MCUXCLSPAKE2P_BLOB_KIND_PROVER_W0W1:
        {
            /* Unreachable in normal flow, redundant check against unexpected behaviour or FI. */
            if (MCUXCLSPAKE2P_ROLE_PROVER != role)
            {
                MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_init, MCUXCLSPAKE2P_STATUS_FAULT);
            }

            /* Validate w1: 0 < w1 < n. */
            MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(w1Key);
            MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_init, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
                mcuxClKey_init(session, w1Key, mcuxClKey_Type_WeierECC_NIST_P256_Priv, MCUXCLSPAKE2P_BLOB_W1(pKeyBlob), sizeof(pCtx->w1)));
            MCUXCLSPAKE2P_STEP_LIB_MAP_OR_EXIT(mcuxClSpake2p_init, mcuxClKey_validate,
                mcuxClKey_validate(session, mcuxClKey_Validation_WeierECC_PrivateKey, w1Key),
                (MCUXCLKEY_STATUS_VALIDATION_PASSED == _stepResult) ? MCUXCLSPAKE2P_STATUS_OK : MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);

            /* [CCC] section 18.1: "w0 and w1 shall not equal." */
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_CCC)
            if (MCUXCLSPAKE2P_VARIANT_CCC == variant)
            {
                MCUXCLSPAKE2P_STEP_LIB_MAP_OR_EXIT(mcuxClSpake2p_init, mcuxCsslMemory_SecureCompare,
                    mcuxCsslMemory_SecureCompare(MCUX_CSSL_PI_PROTECT(
                    MCUXCLSPAKE2P_BLOB_W0(pKeyBlob), MCUXCLSPAKE2P_BLOB_W1(pKeyBlob), sizeof(pCtx->w0)),
                    MCUXCLSPAKE2P_BLOB_W0(pKeyBlob), MCUXCLSPAKE2P_BLOB_W1(pKeyBlob), sizeof(pCtx->w0)),
                    (MCUXCSSLMEMORY_STATUS_NOT_EQUAL == _stepResult) ? MCUXCLSPAKE2P_STATUS_OK : MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
            }
#endif
            break;
        }
        case MCUXCLSPAKE2P_BLOB_KIND_VERIFIER_W0L:
        {
            if (MCUXCLSPAKE2P_ROLE_VERIFIER != role)
            {
                MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_init, MCUXCLSPAKE2P_STATUS_FAULT);
            }

            /* Reject any encoding other than SEC1 uncompressed (0x04||x||y);
             * this component never provisions/accepts a compressed L. */
            if (MCUXCLSPAKE2P_SEC1_UNCOMPRESSED_TAG != MCUXCLSPAKE2P_BLOB_L(pKeyBlob)[0])
            {
                MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_init, MCUXCLSPAKE2P_STATUS_INVALID_POINT);
            }

            /* Validate that L decodes to a valid, non-identity point on the curve. */
            uint8_t decodedL[MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS];
            MCUXCLBUFFER_INIT_RO(lInBuf,      session, MCUXCLSPAKE2P_BLOB_L(pKeyBlob), MCUXCLSPAKE2P_P256_SIZE_POINT);
            MCUXCLBUFFER_INIT(   lDecodedBuf, session, decodedL, sizeof(decodedL));

            MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_init, mcuxClEcc_WeierECC_DecodePoint, MCUXCLECC_STATUS_OK,
                mcuxClEcc_WeierECC_DecodePoint(
                    session, lInBuf, lDecodedBuf, mcuxClEcc_WeierECC_PointEncType_SEC,
                    MCUX_CSSL_ANALYSIS_START_SUPPRESS_DISCARD_CONST_QUALIFIER()
                    (mcuxClEcc_Weier_DomainParams_t *) &mcuxClEcc_Weier_DomainParams_NIST_P256
                    MCUX_CSSL_ANALYSIS_STOP_SUPPRESS_DISCARD_CONST_QUALIFIER()
                ));

            MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(lKey);
            MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_init, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
                mcuxClKey_init(session, lKey, mcuxClKey_Type_WeierECC_NIST_P256_Pub, (const uint8_t *)decodedL, sizeof(decodedL)));
            MCUXCLSPAKE2P_STEP_LIB_MAP_OR_EXIT(mcuxClSpake2p_init, mcuxClKey_validate,
                mcuxClKey_validate(session, mcuxClKey_Validation_WeierECC_PublicKey, lKey),
                (MCUXCLKEY_STATUS_VALIDATION_PASSED == _stepResult) ? MCUXCLSPAKE2P_STATUS_OK : MCUXCLSPAKE2P_STATUS_INVALID_POINT);
            break;
        }
        default:
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_init, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    /* All checks passed: now copy the secrets into the working context. */
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_init, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(
            MCUXCLSPAKE2P_BLOB_W0(pKeyBlob), pCtx->w0, sizeof(pCtx->w0), sizeof(pCtx->w0)),
            (const void *) MCUXCLSPAKE2P_BLOB_W0(pKeyBlob), pCtx->w0, sizeof(pCtx->w0), sizeof(pCtx->w0)));

    if (MCUXCLSPAKE2P_BLOB_KIND_PROVER_W0W1 == blobKind)
    {
        MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_init, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
            mcuxCsslMemory_Copy(
                MCUX_CSSL_PI_PROTECT(
                MCUXCLSPAKE2P_BLOB_W1(pKeyBlob), pCtx->w1, sizeof(pCtx->w1), sizeof(pCtx->w1)),
                (const void *) MCUXCLSPAKE2P_BLOB_W1(pKeyBlob), pCtx->w1, sizeof(pCtx->w1), sizeof(pCtx->w1)));
    }
    else
    {
        MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_init, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
            mcuxCsslMemory_Copy(
                MCUX_CSSL_PI_PROTECT(
                MCUXCLSPAKE2P_BLOB_L(pKeyBlob), pCtx->L, sizeof(pCtx->L), sizeof(pCtx->L)),
                (const void *) MCUXCLSPAKE2P_BLOB_L(pKeyBlob), pCtx->L, sizeof(pCtx->L), sizeof(pCtx->L)));
    }

    pCtx->phase = MCUXCLSPAKE2P_PHASE_SETUP;

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_init, MCUXCLSPAKE2P_STATUS_OK);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_setContext)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_setContext(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    const uint8_t *pData,
    uint32_t len
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_setContext);

    if ((session == NULL) || (pCtx == NULL) || ((pData == NULL) && (len != 0u)))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setContext, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    /* Only allowed during setup. pCtx->contextSet (set below on success)
     * lets a PSA-compatible caller distinguish "context explicitly set to
     * empty" from "context never set" - see its doc comment. */
    if (MCUXCLSPAKE2P_PHASE_SETUP != pCtx->phase)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setContext, MCUXCLSPAKE2P_STATUS_INVALID_STATE);
    }

    /* pData is stored as-is for every variant, bounded by
     * MCUXCLSPAKE2P_MAX_CONTEXT_SIZE. For [MATTER] the caller is responsible
     * for hashing the context before calling this function - see this
     * function's doc comment. [CCC]'s raw TLV bytes are consumed later as
     * the confirmation-key HKDF info suffix (mcuxClSpake2p_KeySchedule.c),
     * not part of the transcript. [RFC9383]'s raw context is part of the
     * transcript verbatim. */
    if (len > MCUXCLSPAKE2P_MAX_CONTEXT_SIZE)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setContext, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_setContext, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(
            pData, pCtx->context, sizeof(pCtx->context), len),
            pData, pCtx->context, sizeof(pCtx->context), len));

    pCtx->contextLen = len;
    pCtx->contextSet = true;

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setContext, MCUXCLSPAKE2P_STATUS_OK);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_setIdentity)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_setIdentity(
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Identity_t which,
    const uint8_t *pId,
    uint32_t len
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_setIdentity);

    if ((pCtx == NULL) || ((pId == NULL) && (len != 0u)))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setIdentity, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    if (MCUXCLSPAKE2P_PHASE_SETUP != pCtx->phase)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setIdentity, MCUXCLSPAKE2P_STATUS_INVALID_STATE);
    }

    /*
     * [RFC9383] uses identity fields (both HMAC and CMAC ciphersuites).
     * [MATTER]  always uses two empty identities (section 3.10.3, the two
     *           null-lengths in TT), so it does not accept caller-supplied ones.
     * [CCC]     does not use identity fields at all.
     */
    if ((MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256 != pCtx->variant)
        && (MCUXCLSPAKE2P_VARIANT_RFC9383_CMAC_AES128 != pCtx->variant))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setIdentity, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    if (len > MCUXCLSPAKE2P_MAX_IDENTITY_SIZE)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setIdentity, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    uint8_t *pDestIdentity = NULL;
    uint32_t *pDestIdentityLen = NULL;
    switch (which)
    {
        case MCUXCLSPAKE2P_IDENTITY_OWN:
            pDestIdentity    = pCtx->ownIdentity;
            pDestIdentityLen = &pCtx->ownIdentityLen;
            break;
        case MCUXCLSPAKE2P_IDENTITY_PEER:
            pDestIdentity    = pCtx->peerIdentity;
            pDestIdentityLen = &pCtx->peerIdentityLen;
            break;
        default:
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setIdentity, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_setIdentity, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(
            pId, pDestIdentity, MCUXCLSPAKE2P_MAX_IDENTITY_SIZE, len),
            pId, pDestIdentity, MCUXCLSPAKE2P_MAX_IDENTITY_SIZE, len));

    *pDestIdentityLen = len;

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_setIdentity, MCUXCLSPAKE2P_STATUS_OK);
}


/**********************************************************/
/* Key exchange                                             */
/**********************************************************/

/**
 * @internal
 * @brief Draws a fresh ephemeral scalar and computes its public point.
 *
 * Implements the `x <- [0, p-1]` / `y <- [0, p-1]` step of [RFC9383] section
 * 3.3 together with the `x*P` / `y*P` half of the key share formula. A single
 * #mcuxClKey_generate_keypair call covers both: it draws a uniformly random
 * scalar in [1, n-1] from the session's RNG and computes the matching public
 * point ([RFC9383] section 6 requires a cryptographically secure PRNG here).
 *
 * @param[out] pCtx      pCtx->ephemeralScalar receives the scalar (retained
 *                       for mcuxClSpake2p_KeySchedule.c's Z/V computation).
 * @param[out] pPointOut Receives `x*P` as the bare 64-byte `x||y` form (no
 *                       SEC1 0x04 prefix - the convention of
 *                       mcuxClEcc_ArithmeticOperation). Must be word-aligned.
 *
 * @attention The caller must have initialized the session's RNG before
 *            calling this function; mcuxClKey_generate_keypair otherwise
 *            dereferences a NULL random mode.
 */
MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_generateEphemeralKeyPair)
static MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_generateEphemeralKeyPair(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pPointOut
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_generateEphemeralKeyPair);

    MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(ephemeralScalarKey);
    MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(ephemeralPointKey);

    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_generateEphemeralKeyPair, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
        mcuxClKey_init(session, ephemeralScalarKey, mcuxClKey_Type_WeierECC_NIST_P256_Priv,
                       (const uint8_t *)pCtx->ephemeralScalar, MCUXCLSPAKE2P_P256_SIZE_SCALAR));

    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_generateEphemeralKeyPair, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
        mcuxClKey_init(session, ephemeralPointKey, mcuxClKey_Type_WeierECC_NIST_P256_Pub,
                       (const uint8_t *)pPointOut, MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS));

    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_generateEphemeralKeyPair, mcuxClKey_generate_keypair, MCUXCLKEY_STATUS_OK,
        mcuxClKey_generate_keypair(session, mcuxClKey_Generation_ECDH, ephemeralScalarKey, ephemeralPointKey));

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateEphemeralKeyPair, MCUXCLSPAKE2P_STATUS_OK);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_generateShare)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_generateShare(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pOut,
    uint32_t *pOutLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_generateShare);

    if ((session == NULL) || (pCtx == NULL) || (pOut == NULL) || (pOutLen == NULL))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    if (*pOutLen < MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    /*
     * [RFC9383] section 3.3:  prover   computes X = x*P + w0*M
     *                         verifier computes Y = y*P + w0*N
     * Same assignment used by [MATTER] section 3.10.1/3.10.2 (pA/pB) and
     * [CCC] section 18.1 (X/Y). Only the seed point and destination buffer
     * differ between roles.
     *
     * The prover sends its share first ([RFC9383] section 3.3, [MATTER]
     * Pake1, [CCC] SPAKE2+ REQUEST response); the verifier computes its own
     * only after processing the prover's. Enforced per-role below, matching
     * the two sequences documented at #mcuxClSpake2p_Phase_t.
     */
    const uint8_t *pSeedPoint = NULL;
    uint8_t *pOwnShare = NULL;
    mcuxClSpake2p_Phase_t requiredPhase = MCUXCLSPAKE2P_PHASE_UNINITIALIZED;
    mcuxClSpake2p_Phase_t nextPhase = MCUXCLSPAKE2P_PHASE_UNINITIALIZED;

    if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
    {
        pSeedPoint    = mcuxClSpake2p_P256_M;
        pOwnShare     = pCtx->shareP;
        requiredPhase = MCUXCLSPAKE2P_PHASE_SETUP;
        nextPhase     = MCUXCLSPAKE2P_PHASE_SHARE_GENERATED;
    }
    else if (MCUXCLSPAKE2P_ROLE_VERIFIER == pCtx->role)
    {
        pSeedPoint    = mcuxClSpake2p_P256_N;
        pOwnShare     = pCtx->shareV;
        requiredPhase = MCUXCLSPAKE2P_PHASE_SHARE_PROCESSED;
        nextPhase     = MCUXCLSPAKE2P_PHASE_SHARES_EXCHANGED;
    }
    else
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    if (requiredPhase != pCtx->phase)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, MCUXCLSPAKE2P_STATUS_INVALID_STATE);
    }

    /* seedPointMultiple (w0*M or w0*N, password-derived) is a secret
     * intermediate; every early exit below wipes it explicitly before
     * returning. ephemeralPoint (x*P/y*P) is public, no wipe needed. */
    ALIGNED uint8_t seedPointMultiple[MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS];
    ALIGNED uint8_t ephemeralPoint[MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS];

    MCUXCLBUFFER_INIT_RO(buffW0,                  session, pCtx->w0,                                 sizeof(pCtx->w0));
    MCUXCLBUFFER_INIT_RO(buffSeedPoint,           session, &pSeedPoint[MCUXCLSPAKE2P_SEC1_TAG_SIZE], MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS);
    MCUXCLBUFFER_INIT(   buffSeedPointMultiple,   session, seedPointMultiple,                        sizeof(seedPointMultiple));
    MCUXCLBUFFER_INIT_RO(buffEphemeralPoint,      session, ephemeralPoint,                           sizeof(ephemeralPoint));
    MCUXCLBUFFER_INIT_RO(buffSeedPointMultipleRo, session, seedPointMultiple,                        sizeof(seedPointMultiple));
    MCUXCLBUFFER_INIT(   buffShare,               session, &pOwnShare[MCUXCLSPAKE2P_SEC1_TAG_SIZE],  MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS);

    /*
     * [CCC] section 18.1 requires the share to be redrawn should it come out
     * as the point at infinity, see MCUXCLSPAKE2P_MAX_SHARE_ATTEMPTS. Both
     * point operations can report it, so the scalar generation and the whole
     * computation - not just the final addition - sit inside the retry loop.
     */
    mcuxClSpake2p_Status_t shareStatus = MCUXCLSPAKE2P_STATUS_INVALID_POINT;

    for (uint32_t attempt = 0u;
         (attempt < MCUXCLSPAKE2P_MAX_SHARE_ATTEMPTS) && (MCUXCLSPAKE2P_STATUS_OK != shareStatus);
         ++attempt)
    {
        /* x*P (prover) or y*P (verifier), with a fresh scalar every attempt. */
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_generateEphemeralKeyPair));
        MCUX_CSSL_FP_FUNCTION_CALL(retEphemeral,
            mcuxClSpake2p_generateEphemeralKeyPair(session, pCtx, ephemeralPoint));
        if (MCUXCLSPAKE2P_STATUS_OK != retEphemeral)
        {
            /* seedPointMultiple may still hold w0*M/N from a previous attempt. */
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, retEphemeral);
        }

        /* w0*M (prover) or w0*N (verifier). Cannot legitimately be the
         * neutral point (w0 != 0 mod n and M/N != identity are both
         * enforced at init-time key validation), so any NEUTRAL_POINT
         * report here is itself a fault, not a retry condition. */
        uint32_t seedPointMultipleSize = 0u;
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEcc_ArithmeticOperation));
        MCUX_CSSL_FP_FUNCTION_CALL(retScalarMult,
            mcuxClEcc_ArithmeticOperation(session,
                                         mcuxClEcc_ArithmeticOperation_SecureScalarMult,
                                         MCUX_CSSL_ANALYSIS_START_SUPPRESS_DISCARD_CONST_QUALIFIER()
                                         (mcuxClEcc_Weier_DomainParams_t *) &mcuxClEcc_Weier_DomainParams_NIST_P256
                                         MCUX_CSSL_ANALYSIS_STOP_SUPPRESS_DISCARD_CONST_QUALIFIER(),
                                         buffW0, sizeof(pCtx->w0),
                                         buffSeedPoint, MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS,
                                         buffSeedPointMultiple, &seedPointMultipleSize));
        if ((MCUXCLECC_STATUS_OK != retScalarMult) || (sizeof(seedPointMultiple) != seedPointMultipleSize))
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, MCUXCLSPAKE2P_STATUS_FAULT);
        }

        /* X = x*P + w0*M, or Y = y*P + w0*N. */
        uint32_t shareSize = 0u;
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEcc_ArithmeticOperation));
        MCUX_CSSL_FP_FUNCTION_CALL(retPointAdd,
            mcuxClEcc_ArithmeticOperation(session,
                                         mcuxClEcc_ArithmeticOperation_PointAdd,
                                         MCUX_CSSL_ANALYSIS_START_SUPPRESS_DISCARD_CONST_QUALIFIER()
                                         (mcuxClEcc_Weier_DomainParams_t *) &mcuxClEcc_Weier_DomainParams_NIST_P256
                                         MCUX_CSSL_ANALYSIS_STOP_SUPPRESS_DISCARD_CONST_QUALIFIER(),
                                         buffEphemeralPoint, sizeof(ephemeralPoint),
                                         buffSeedPointMultipleRo, sizeof(seedPointMultiple),
                                         buffShare, &shareSize));
        if (MCUXCLECC_STATUS_NEUTRAL_POINT == retPointAdd)
        {
            /* x*P == -(w0*M), so the share would be the point at infinity,
             * which [CCC] section 18.1 forbids. Redraw x. */
            shareStatus = MCUXCLSPAKE2P_STATUS_INVALID_POINT;
        }
        else if ((MCUXCLECC_STATUS_OK != retPointAdd) || (MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS != shareSize))
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, MCUXCLSPAKE2P_STATUS_FAULT);
        }
        else
        {
            shareStatus = MCUXCLSPAKE2P_STATUS_OK;
        }
    }

    if (MCUXCLSPAKE2P_STATUS_OK != shareStatus)
    {
        /* Every attempt yielded the neutral point. */
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    /* Complete the SEC1 uncompressed encoding of the share. */
    pOwnShare[0] = MCUXCLSPAKE2P_SEC1_UNCOMPRESSED_TAG;

    /* Hand the share to the caller. */
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_generateShare, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(
            pOwnShare, pOut, MCUXCLSPAKE2P_P256_SIZE_POINT, MCUXCLSPAKE2P_P256_SIZE_POINT),
            pOwnShare, pOut, MCUXCLSPAKE2P_P256_SIZE_POINT, MCUXCLSPAKE2P_P256_SIZE_POINT));

    *pOutLen = MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE;
    pCtx->phase = nextPhase;

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateShare, MCUXCLSPAKE2P_STATUS_OK);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_processShare)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_processShare(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    const uint8_t *pIn,
    uint32_t inLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_processShare);

    if ((session == NULL) || (pCtx == NULL) || ((pIn == NULL) && (inLen != 0u)))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_processShare, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    /* Mirror of mcuxClSpake2p_generateShare's ordering enforcement: the
     * verifier processes the prover's share first, the prover processes the
     * verifier's share only after having sent its own. See
     * #mcuxClSpake2p_Phase_t for the two sequences. */
    uint8_t *pTheirShare = NULL;
    mcuxClSpake2p_Phase_t requiredPhase = MCUXCLSPAKE2P_PHASE_UNINITIALIZED;
    mcuxClSpake2p_Phase_t nextPhase = MCUXCLSPAKE2P_PHASE_UNINITIALIZED;

    if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
    {
        pTheirShare   = pCtx->shareV;
        requiredPhase = MCUXCLSPAKE2P_PHASE_SHARE_GENERATED;
        nextPhase     = MCUXCLSPAKE2P_PHASE_SHARES_EXCHANGED;
    }
    else if (MCUXCLSPAKE2P_ROLE_VERIFIER == pCtx->role)
    {
        pTheirShare   = pCtx->shareP;
        requiredPhase = MCUXCLSPAKE2P_PHASE_SETUP;
        nextPhase     = MCUXCLSPAKE2P_PHASE_SHARE_PROCESSED;
    }
    else
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_processShare, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    if (requiredPhase != pCtx->phase)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_processShare, MCUXCLSPAKE2P_STATUS_INVALID_STATE);
    }

    if (MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE != inLen)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_processShare, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    /*
     * [MATTER]/[CCC]/[RFC9383] all mandate the SEC1 *uncompressed* point
     * encoding (0x04||x||y) on the wire, so any other leading byte is a
     * protocol violation here, not merely an alternative valid encoding.
     */
    if (MCUXCLSPAKE2P_SEC1_UNCOMPRESSED_TAG != pIn[0])
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_processShare, MCUXCLSPAKE2P_STATUS_INVALID_POINT);
    }

    /* Decode and validate the point ([RFC9383] section 6 requirement). */
    uint8_t decodedPoint[MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS];
    MCUXCLBUFFER_INIT_RO(inBuf,      session, pIn, MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE);
    MCUXCLBUFFER_INIT(  decodedBuf,  session, decodedPoint, sizeof(decodedPoint));
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_processShare, mcuxClEcc_WeierECC_DecodePoint, MCUXCLECC_STATUS_OK,
        mcuxClEcc_WeierECC_DecodePoint(
            session, inBuf, decodedBuf, mcuxClEcc_WeierECC_PointEncType_SEC,
            MCUX_CSSL_ANALYSIS_START_SUPPRESS_DISCARD_CONST_QUALIFIER()
            (mcuxClEcc_Weier_DomainParams_t *) &mcuxClEcc_Weier_DomainParams_NIST_P256
            MCUX_CSSL_ANALYSIS_STOP_SUPPRESS_DISCARD_CONST_QUALIFIER()
        ));

    MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(pubKey);
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_processShare, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
        mcuxClKey_init(session, pubKey, mcuxClKey_Type_WeierECC_NIST_P256_Pub, (const uint8_t *)decodedPoint, sizeof(decodedPoint)));
    MCUXCLSPAKE2P_STEP_LIB_MAP_OR_EXIT(mcuxClSpake2p_processShare, mcuxClKey_validate,
        mcuxClKey_validate(session, mcuxClKey_Validation_WeierECC_PublicKey, pubKey),
        (MCUXCLKEY_STATUS_VALIDATION_PASSED == _stepResult) ? MCUXCLSPAKE2P_STATUS_OK : MCUXCLSPAKE2P_STATUS_INVALID_POINT);

    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_processShare, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(
            pIn, pTheirShare, sizeof(pCtx->shareP), inLen),
            pIn, pTheirShare, sizeof(pCtx->shareP), inLen));

    pCtx->phase = nextPhase;

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_processShare, MCUXCLSPAKE2P_STATUS_OK);
}


/**********************************************************/
/* Teardown                                                 */
/**********************************************************/

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_abort)
MCUX_CSSL_FP_PROTECTED_TYPE(void) mcuxClSpake2p_abort(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_abort);

    (void) session;

    if (pCtx == NULL)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT_VOID(mcuxClSpake2p_abort);
    }

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(mcuxClSpake2p_Context_t));

    MCUX_CSSL_FP_FUNCTION_EXIT_VOID(mcuxClSpake2p_abort);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_wipeSpentSecrets)
MCUX_CSSL_FP_PROTECTED_TYPE(void) mcuxClSpake2p_wipeSpentSecrets(
    mcuxClSpake2p_Context_t *pCtx
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_wipeSpentSecrets);

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx->w0, sizeof(pCtx->w0));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx->w1, sizeof(pCtx->w1));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx->ephemeralScalar, sizeof(pCtx->ephemeralScalar));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx->confirmKeyProver, sizeof(pCtx->confirmKeyProver));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx->confirmKeyVerifier, sizeof(pCtx->confirmKeyVerifier));

    MCUX_CSSL_FP_FUNCTION_EXIT_VOID(mcuxClSpake2p_wipeSpentSecrets);
}
