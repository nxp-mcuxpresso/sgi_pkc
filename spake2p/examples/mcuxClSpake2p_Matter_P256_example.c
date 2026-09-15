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
 * @example mcuxClSpake2p_Matter_P256_example.c
 * @brief   Example for the mcuxClSpake2p component: Matter PASE test vector
 *
 * Exercises #MCUXCLSPAKE2P_VARIANT_MATTER using "Test Set #01 of Spake2p
 * Parameters" from the Project CHIP / Matter SDK's own unit test,
 * src/protocols/secure_channel/tests/TestPASESession.cpp (function
 * PASETestSpake2p01_PinCode / PASETestSpake2p01_IterationCount / _Salt /
 * _PASEVerifier, connectedhomeip repository, retrieved from the upstream
 * source at the time of writing):
 *
 *   PinCode        = 20202021
 *   IterationCount = 1000
 *   Salt           = "SPAKE2P Key Salt" (16 ASCII bytes)
 *   PASEVerifier   = w0 || L (97 bytes, given below as sTestSpake2p01_W0 /
 *                    sTestSpake2p01_L)
 *
 * as well as the transcript context string CHIP actually uses at runtime,
 * confirmed directly against src/protocols/secure_channel/PASESession.cpp:
 *
 *   kSpake2pContext = "CHIP PAKE V1 Commissioning" (26 ASCII bytes)
 *
 * This component does not implement the SPAKE2+ registration phase (see
 * mcuxClSpake2p_Constants.c); w0 is therefore taken directly from the
 * published PASEVerifier.mW0 above. The CHIP SDK does not publish w1 for
 * this vector (only the verifier-side w0/L are; w1 is intentionally never
 * persisted on the Commissionee/verifier side, per [MATTER] section 3.10,
 * "w1 SHALL NOT be stored in the Responder"), so sTestSpake2p01_W1 below was
 * independently derived outside of this component (PBKDF2-HMAC-SHA256 on
 * the same PinCode/Salt/IterationCount, then reduced mod n in plain Python)
 * and confirmed to reproduce the published PASEVerifier.mL = w1 * P exactly
 * bit-for-bit.
 *
 * This example runs a prover-vs-verifier loopback using this fixed (w0, w1,
 * L) triple, exercising the full protocol both ways and asserting both
 * sides derive the same Ke and that key confirmation succeeds. CHIP's own
 * test exercises the full PASE handshake at the protocol/session level and
 * does not publish intermediate shareP/shareV/confirmation/shared-key byte
 * values, so this is a self-consistency check for those, not independent
 * evidence that this component's transcript layout matches the real CHIP
 * SDK bit-for-bit - only w0 and L (derived from w1) are independently
 * verified.
 *
 * @note [MATTER] section 3.10.4's key schedule (Ka||Ke = Hash(TT); KcA||KcB
 *       = HKDF(Ka, "ConfirmationKeys")) is the same draft-02 lineage schedule
 *       exercised end-to-end, byte-for-byte, against a real published vector
 *       by mcuxClSpake2p_Draft02_P256_example.c (draft-bar-cfrg-spake2plus-02
 *       Appendix B, vector 4). That example is this component's actual
 *       known-answer coverage of the "ConfirmationKeys" HKDF path; no public
 *       Matter/CSA document publishes shareP/shareV/Ke/confirm values for
 *       this test set, so no independent Matter-specific vector exists to
 *       add here beyond what draft-02's vector already proves for the
 *       identical code path.
 */

#include <stdbool.h>
#include <string.h>

#include <mcuxClSession.h>
#include <mcuxClKey.h>
#include <mcuxClEcc.h>
#include <mcuxClHash.h>
#include <mcuxClHashModes.h>
#include <mcuxClBuffer.h>
#include <mcuxClCore_Examples.h>
#include <mcuxClExample_Session_Helper.h>
#include <mcuxClExample_RNG_Helper.h>

#include <mcuxClSpake2p.h>
#include "mcuxClSpake2p_Types.h"


/**********************************************************/
/* CHIP SDK "Test Set #01 of Spake2p Parameters"                             */
/* (src/protocols/secure_channel/tests/TestPASESession.cpp)                  */
/**********************************************************/

/* PASEVerifier.mW0, published by the CHIP SDK for PinCode = 20202021,
 * Salt = "SPAKE2P Key Salt", IterationCount = 1000. */
static const uint8_t sTestSpake2p01_W0[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0xB9u, 0x61u, 0x70u, 0xAAu, 0xE8u, 0x03u, 0x34u, 0x68u,
    0x84u, 0x72u, 0x4Fu, 0xE9u, 0xA3u, 0xB2u, 0x87u, 0xC3u,
    0x03u, 0x30u, 0xC2u, 0xA6u, 0x60u, 0x37u, 0x5Du, 0x17u,
    0xBBu, 0x20u, 0x5Au, 0x8Cu, 0xF1u, 0xAEu, 0xCBu, 0x35u
};

/* w1, NOT published by the CHIP SDK for this vector (see file header).
 * Independently re-derived and confirmed to reproduce sTestSpake2p01_L
 * below (w1 * P) bit-for-bit. */
static const uint8_t sTestSpake2p01_W1[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0x82u, 0x3Du, 0x26u, 0x42u, 0x25u, 0xE3u, 0x6Fu, 0x49u,
    0x23u, 0xB4u, 0x3Au, 0xD6u, 0x4Fu, 0x8Cu, 0x86u, 0x2Au,
    0x30u, 0xF4u, 0xA1u, 0x29u, 0xBBu, 0xF9u, 0xEEu, 0x80u,
    0x74u, 0xA3u, 0x2Du, 0x6Du, 0x67u, 0x58u, 0x6Au, 0x90u
};

/* PASEVerifier.mL = w1 * P, SEC1 uncompressed, published by the CHIP SDK.
 * Cross-checked (outside of this component) to equal sTestSpake2p01_W1 * P
 * exactly, confirming sTestSpake2p01_W1 above. */
static const uint8_t sTestSpake2p01_L[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u, 0x57u, 0xF8u, 0xABu, 0x79u, 0xEEu, 0x25u, 0x3Au,
    0xB6u, 0xA8u, 0xE4u, 0x6Bu, 0xB0u, 0x9Eu, 0x54u, 0x3Au,
    0xE4u, 0x22u, 0x73u, 0x6Du, 0xE5u, 0x01u, 0xE3u, 0xDBu,
    0x37u, 0xD4u, 0x41u, 0xFEu, 0x34u, 0x49u, 0x20u, 0xD0u,
    0x95u, 0x48u, 0xE4u, 0xC1u, 0x82u, 0x40u, 0x63u, 0x0Cu,
    0x4Fu, 0xF4u, 0x91u, 0x3Cu, 0x53u, 0x51u, 0x38u, 0x39u,
    0xB7u, 0xC0u, 0x7Fu, 0xCCu, 0x06u, 0x27u, 0xA1u, 0xB8u,
    0x57u, 0x3Au, 0x14u, 0x9Fu, 0xCDu, 0x1Fu, 0xA4u, 0x66u,
    0xCFu
};

/* "CHIP PAKE V1 Commissioning" (26 ASCII bytes, confirmed byte-for-byte
 * against [MATTER] section 3.10.3's ContextPrefixValue[26] array and against
 * src/protocols/secure_channel/PASESession.cpp's kSpake2pContext). In a real
 * commissioning flow this raw prefix is followed by the serialized
 * PBKDFParamRequest and PBKDFParamResponse TLV messages as they are
 * exchanged, and the caller hashes the concatenation with SHA-256 before
 * calling mcuxClSpake2p_setContext ([MATTER] section 3.10.3); this component
 * does not perform that hashing itself. This example uses only the fixed
 * prefix, with empty PBKDFParamRequest/Response (a supported degenerate case
 * per [MATTER] section 3.10.3: "in case ... messages are not exchanged, they
 * SHALL be replaced by empty strings"), since it does not model the full
 * message exchange.
 */
static const uint8_t kSpake2pContextPrefix[26] =
{
    0x43u, 0x48u, 0x49u, 0x50u, 0x20u, 0x50u, 0x41u, 0x4Bu,
    0x45u, 0x20u, 0x56u, 0x31u, 0x20u, 0x43u, 0x6Fu, 0x6Du,
    0x6Du, 0x69u, 0x73u, 0x73u, 0x69u, 0x6Fu, 0x6Eu, 0x69u,
    0x6Eu, 0x67u
};


/* Workarea sizes. The largest single operation invoked from this example is
 * taken over mcuxClKey_generate_keypair (CPU 472, PKC 960) and the
 * mcuxClEcc_ArithmeticOperation calls used by mcuxClSpake2p_generateShare /
 * processShare (SecureScalarMult: CPU 156, PKC 960; PointAdd: CPU 164,
 * PKC 1040); operations run sequentially and free their workarea, so the
 * maxima 472 and 1040 apply rather than the sum. The values below keep
 * generous headroom for the hash and MAC steps of the key schedule. */
#define MAX_CPUWA_SIZE  MCUXCLSPAKE2P_WA_CPU_SIZE
#define MAX_PKCWA_SIZE  MCUXCLSPAKE2P_WA_PKC_SIZE

/**
 * Runs a full Prover vs. Verifier exchange using the fixed (w0, w1, L)
 * triple derived from the CHIP SDK's Test Set #01, asserting both sides
 * agree on the shared secret Ke and that key confirmation succeeds both
 * ways.
 *
 * With @p wrongPassword set, the prover is given a w0 that differs from the
 * verifier's. Key confirmation must then fail with
 * #MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED, and a retry of the same
 * mcuxClSpake2p_verifyConfirm call must be rejected with
 * #MCUXCLSPAKE2P_STATUS_INVALID_STATE instead of being accepted under wiped
 * confirmation keys.
 */
static bool runMatterLoopback(mcuxClSession_Handle_t pSession, bool wrongPassword)
{
    uint8_t proverBlob[MCUXCLSPAKE2P_P256_SIZE_PROVER_BLOB];
    uint8_t verifierBlob[MCUXCLSPAKE2P_P256_SIZE_VERIFIER_BLOB];
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W0(proverBlob), sTestSpake2p01_W0, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W1(proverBlob), sTestSpake2p01_W1, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    if (wrongPassword)
    {
        MCUXCLSPAKE2P_BLOB_W0(proverBlob)[MCUXCLSPAKE2P_P256_SIZE_SCALAR - 1u] ^= 0x01u;
    }
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W0(verifierBlob), sTestSpake2p01_W0, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    (void) memcpy(MCUXCLSPAKE2P_BLOB_L(verifierBlob), sTestSpake2p01_L, MCUXCLSPAKE2P_P256_SIZE_POINT);

    mcuxClSpake2p_Context_t proverCtx;
    mcuxClSpake2p_Context_t verifierCtx;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_init,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_init(pSession, &proverCtx,
            MCUXCLSPAKE2P_VARIANT_MATTER, MCUXCLSPAKE2P_ROLE_PROVER, proverBlob, sizeof(proverBlob))
    );

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_init,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_init(pSession, &verifierCtx,
        MCUXCLSPAKE2P_VARIANT_MATTER, MCUXCLSPAKE2P_ROLE_VERIFIER, verifierBlob, sizeof(verifierBlob))
    );

    /* Degenerate context: fixed prefix only, empty PBKDFParamRequest/Response.
     *
     * mcuxClSpake2p_setContext expects the already-hashed 32-byte digest for
     * #MCUXCLSPAKE2P_VARIANT_MATTER (see its doc comment); this component
     * does not hash the context itself. In a real commissioning flow the
     * caller feeds the prefix and both PBKDFParam messages into the hash as
     * they are exchanged, as CHIP's PASESession does; this example hashes
     * only the fixed prefix in one shot, matching the degenerate empty-
     * messages case above. */
    uint8_t contextDigest[MCUXCLHASH_OUTPUT_SIZE_SHA_256];
    uint32_t contextDigestLen = 0u;
    MCUXCLBUFFER_INIT_RO(contextPrefixBuf, pSession, kSpake2pContextPrefix, sizeof(kSpake2pContextPrefix));
    MCUXCLBUFFER_INIT(contextDigestBuf, pSession, contextDigest, sizeof(contextDigest));
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClHash_compute,
        MCUXCLHASH_STATUS_OK,
        false,
        mcuxClHash_compute(pSession, mcuxClHash_Algorithm_Sha256, contextPrefixBuf,
            sizeof(kSpake2pContextPrefix), contextDigestBuf, &contextDigestLen));
    if (sizeof(contextDigest) != contextDigestLen)
    {
        return false;
    }

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setContext,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_setContext(pSession, &proverCtx, contextDigest, contextDigestLen)
    );
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setContext,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_setContext(pSession, &verifierCtx, contextDigest, contextDigestLen)
    );

    /* [MATTER] always uses empty identities - do not call
     * mcuxClSpake2p_setIdentity for this variant, see its documentation. */

    uint8_t shareP[MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE];
    uint8_t shareV[MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE];
    uint32_t shareLen = MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_generateShare,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_generateShare(pSession, &proverCtx, shareP, &shareLen));
    if (MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE != shareLen)
    {
        return false;
    }
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_processShare,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_processShare(pSession, &verifierCtx, shareP, shareLen));
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_generateShare,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_generateShare(pSession, &verifierCtx, shareV, &shareLen));
    if (MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE != shareLen)
    {
        return false;
    }
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_processShare,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_processShare(pSession, &proverCtx, shareV, shareLen));

    uint8_t confirmV[MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256];
    uint8_t confirmP[MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256];
    uint32_t confirmLen = MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_generateConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_generateConfirm(pSession, &verifierCtx, confirmV, &confirmLen));
    if (MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256 != confirmLen)
    {
        return false;
    }
    if (wrongPassword)
    {
        /* The failure is terminal: the retry must not reach the MAC check. */
        mcuxClSpake2p_Status_t firstStatus = MCUXCLSPAKE2P_STATUS_OK;
        mcuxClSpake2p_Status_t retryStatus = MCUXCLSPAKE2P_STATUS_OK;
        MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(firstResult, firstToken,
            mcuxClSpake2p_verifyConfirm(pSession, &proverCtx, confirmV, confirmLen));
        firstStatus = (MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_verifyConfirm) == firstToken) ?
            firstResult : MCUXCLSPAKE2P_STATUS_FAULT;
        MCUX_CSSL_FP_FUNCTION_CALL_END();
        MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(retryResult, retryToken,
            mcuxClSpake2p_verifyConfirm(pSession, &proverCtx, confirmV, confirmLen));
        retryStatus = (MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_verifyConfirm) == retryToken) ?
            retryResult : MCUXCLSPAKE2P_STATUS_FAULT;
        MCUX_CSSL_FP_FUNCTION_CALL_END();
        (void) mcuxClSpake2p_abort(pSession, &proverCtx);
        (void) mcuxClSpake2p_abort(pSession, &verifierCtx);
        return (MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED == firstStatus)
            && (MCUXCLSPAKE2P_STATUS_INVALID_STATE == retryStatus);
    }
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_verifyConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_verifyConfirm(pSession, &proverCtx, confirmV, confirmLen));
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_generateConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_generateConfirm(pSession, &proverCtx, confirmP, &confirmLen));
    if (MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256 != confirmLen)
    {
        return false;
    }
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_verifyConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_verifyConfirm(pSession, &verifierCtx, confirmP, confirmLen));

    uint8_t keP[MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER] = {0u};
    uint8_t keV[MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER] = {0u};
    uint32_t keLen = MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_getSharedKey,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_getSharedKey(pSession, &proverCtx, keP, &keLen));
    if (MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER != keLen)
    {
        return false;
    }
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_getSharedKey,
        MCUXCLSPAKE2P_STATUS_OK,
        false,
        mcuxClSpake2p_getSharedKey(pSession, &verifierCtx, keV, &keLen));
    if (MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER != keLen)
    {
        return false;
    }

    bool keysMatch = mcuxClCore_assertEqual(keP, keV, MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER);

    (void) mcuxClSpake2p_abort(pSession, &proverCtx);
    (void) mcuxClSpake2p_abort(pSession, &verifierCtx);

    return keysMatch;
}

/**
 * Runs the Matter SPAKE2+ example.
 * @retval MCUXCLEXAMPLE_STATUS_OK    The example code completed successfully
 * @retval MCUXCLEXAMPLE_STATUS_ERROR The example code failed
 */
MCUXCLEXAMPLE_FUNCTION(mcuxClSpake2p_Matter_P256_example)
{
    mcuxClSession_Descriptor_t sessionDesc;
    mcuxClSession_Handle_t pSession = &sessionDesc;
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_SESSION(pSession, MAX_CPUWA_SIZE, MAX_PKCWA_SIZE);

    /* Initialize the RNG context and the PRNG. mcuxClSpake2p_generateShare
     * draws its ephemeral scalar via mcuxClKey_generate_keypair, which
     * requires an initialized DRBG and PRNG; without this the key generation
     * dereferences a NULL random mode. A DRBG security strength of at least
     * bitLenN/2 = 128 bits is required for P-256. The RNG context lives in
     * this scope, so it stays valid for the whole runMatterLoopback call. */
#if defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_256)
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_RNG(pSession, MCUXCLRANDOMMODES_CTR_DRBG_AES256_CONTEXT_SIZE, mcuxClRandomModes_Mode_CtrDrbg_AES256_DRG3);
#elif defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_128)
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_RNG(pSession, MCUXCLRANDOMMODES_CTR_DRBG_AES128_CONTEXT_SIZE, mcuxClRandomModes_Mode_CtrDrbg_AES128_DRG3);
#else
    #error "Example not supported for target"
#endif

    if (!runMatterLoopback(pSession, false) || !runMatterLoopback(pSession, true))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    return MCUXCLEXAMPLE_STATUS_OK;
}
