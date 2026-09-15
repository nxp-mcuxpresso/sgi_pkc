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
 * @example mcuxClSpake2p_Draft02_P256_example.c
 * @brief   Example for the mcuxClSpake2p component: draft-02 SPAKE2+ test vector
 *
 * Exercises #MCUXCLSPAKE2P_VARIANT_MATTER (draft-bar-cfrg-spake2plus-02's key
 * schedule: Ka||Ke = Hash(TT), KcA||KcB = HKDF(Ka, "ConfirmationKeys"), Ke
 * output directly with no further KDF - materially different from
 * [RFC9383]'s schedule, which hashes K_main = Hash(TT) as the sole HKDF
 * input key for both confirmation keys AND the shared secret) against
 * draft-bar-cfrg-spake2plus-02 Appendix B, vector 4 (empty A/B identities,
 * matching [MATTER] section 3.10.3's fixed empty-identity transcript
 * exactly). All intermediate and final values below (w0/w1/L, x/y, X/Y,
 * Ka/Ke, KcA/KcB, both confirmation HMACs) were independently re-derived
 * from the published draft-02 vector and cross-checked bit-for-bit; see
 * spake2p_verify_vectors.py's verify_draft02() for the re-derivation script.
 *
 * No published [MATTER] vector exercises this key schedule end-to-end (the
 * real CHIP SDK test, exercised by mcuxClSpake2p_Matter_P256_example.c, only
 * publishes w0/L, not any downstream key) - this draft-02 vector is the
 * closest independent, bit-exact check available for
 * #MCUXCLSPAKE2P_VARIANT_MATTER's actual key-derivation arithmetic.
 *
 * Like the RFC9383 and CCC examples, this cannot call
 * mcuxClSpake2p_generateShare directly (it always draws a fresh ephemeral
 * scalar), so shareP/shareV are fed to mcuxClSpake2p_processShare directly
 * from the vector, and pCtx->shareP/shareV/ephemeralScalar are overwritten
 * with the vector's own values before calling mcuxClSpake2p_generateConfirm,
 * exactly as mcuxClSpake2p_Rfc9383_P256_example.c does.
 */

#include <string.h>

#include <mcuxClSession.h>
#include <mcuxClKey.h>
#include <mcuxClEcc.h>
#include <mcuxClCore_Examples.h>
#include <mcuxClExample_Session_Helper.h>
#include <mcuxClExample_RNG_Helper.h>

#include <mcuxClSpake2p.h>
#include "mcuxClSpake2p_Types.h"


/**********************************************************/
/* draft-bar-cfrg-spake2plus-02 Appendix B, vector 4                        */
/* (Context = "SPAKE2+-P256-SHA256-HKDF draft-01", A = "", B = "")          */
/**********************************************************/

static const uint8_t vec_context[] =
{
    0x53u, 0x50u, 0x41u, 0x4bu, 0x45u, 0x32u, 0x2bu, 0x2du, 0x50u, 0x32u, 0x35u, 0x36u,
    0x2du, 0x53u, 0x48u, 0x41u, 0x32u, 0x35u, 0x36u, 0x2du, 0x48u, 0x4bu, 0x44u, 0x46u,
    0x20u, 0x64u, 0x72u, 0x61u, 0x66u, 0x74u, 0x2du, 0x30u, 0x31u
};

static const uint8_t vec_w0[32] =
{
    0xe6u, 0x88u, 0x7cu, 0xf9u, 0xbdu, 0xfbu, 0x75u, 0x79u, 0xc6u, 0x9bu, 0xf4u, 0x79u,
    0x28u, 0xa8u, 0x45u, 0x14u, 0xb5u, 0xe3u, 0x55u, 0xacu, 0x03u, 0x48u, 0x63u, 0xf7u,
    0xffu, 0xafu, 0x43u, 0x90u, 0xe6u, 0x7du, 0x79u, 0x8cu,
};

static const uint8_t vec_w1[32] =
{
    0x24u, 0xb5u, 0xaeu, 0x4au, 0xbdu, 0xa8u, 0x68u, 0xecu, 0x93u, 0x36u, 0xffu, 0xc3u,
    0xb7u, 0x8eu, 0xe3u, 0x1cu, 0x57u, 0x55u, 0xbeu, 0xf1u, 0x75u, 0x92u, 0x27u, 0xefu,
    0x53u, 0x72u, 0xcau, 0x13u, 0x9bu, 0x94u, 0xe5u, 0x12u,
};

static const uint8_t vec_L[65] =
{
    0x04u, 0x95u, 0x64u, 0x5cu, 0xfbu, 0x74u, 0xdfu, 0x6eu, 0x58u, 0xf9u, 0x74u, 0x8bu,
    0xb8u, 0x3au, 0x86u, 0x62u, 0x0bu, 0xabu, 0x7cu, 0x82u, 0xe1u, 0x07u, 0xf5u, 0x7du,
    0x68u, 0x70u, 0xdau, 0x8cu, 0xbcu, 0xb2u, 0xffu, 0x9fu, 0x70u, 0x63u, 0xa1u, 0x4bu,
    0x64u, 0x02u, 0xc6u, 0x2fu, 0x99u, 0xafu, 0xcbu, 0x97u, 0x06u, 0xa4u, 0xd1u, 0xa1u,
    0x43u, 0x27u, 0x32u, 0x59u, 0xfeu, 0x76u, 0xf1u, 0xc6u, 0x05u, 0xa3u, 0x63u, 0x97u,
    0x45u, 0xa9u, 0x21u, 0x54u, 0xb9u,
};

/* Ephemeral scalar x, fixed by the test vector. */
static const uint8_t vec_x[32] =
{
    0x5bu, 0x47u, 0x86u, 0x19u, 0x80u, 0x4fu, 0x49u, 0x38u, 0xd3u, 0x61u, 0xfbu, 0xbau,
    0x3au, 0x20u, 0x64u, 0x87u, 0x25u, 0x22u, 0x2fu, 0x0au, 0x54u, 0xccu, 0x4cu, 0x87u,
    0x61u, 0x39u, 0xefu, 0xe7u, 0xd9u, 0xa2u, 0x17u, 0x86u,
};

static const uint8_t vec_shareP[65] =
{
    0x04u, 0xa6u, 0xdbu, 0x23u, 0xd0u, 0x01u, 0x72u, 0x3fu, 0xb0u, 0x1fu, 0xcfu, 0xc9u,
    0xd0u, 0x87u, 0x46u, 0xc3u, 0xc2u, 0xa0u, 0xa3u, 0xfeu, 0xffu, 0x86u, 0x35u, 0xd2u,
    0x9cu, 0xadu, 0x28u, 0x53u, 0xe7u, 0x35u, 0x86u, 0x23u, 0x42u, 0x5cu, 0xf3u, 0x97u,
    0x12u, 0xe9u, 0x28u, 0x05u, 0x45u, 0x61u, 0xbau, 0x71u, 0xe2u, 0xdcu, 0x11u, 0xf3u,
    0x00u, 0xf1u, 0x76u, 0x0eu, 0x71u, 0xebu, 0x17u, 0x70u, 0x21u, 0xa8u, 0xf8u, 0x5eu,
    0x78u, 0x68u, 0x90u, 0x71u, 0xcdu,
};

/* Ephemeral scalar y, fixed by the test vector. */
static const uint8_t vec_y[32] =
{
    0x76u, 0x67u, 0x70u, 0xdau, 0xd8u, 0xc8u, 0xeeu, 0xcbu, 0xa9u, 0x36u, 0x82u, 0x3cu,
    0x0au, 0xedu, 0x04u, 0x4bu, 0x8cu, 0x3cu, 0x4fu, 0x76u, 0x55u, 0xe8u, 0xbeu, 0xecu,
    0x44u, 0xa1u, 0x5du, 0xcbu, 0xcau, 0xf7u, 0x8eu, 0x5eu,
};

static const uint8_t vec_shareV[65] =
{
    0x04u, 0x39u, 0x0du, 0x29u, 0xbfu, 0x18u, 0x5cu, 0x3au, 0xbfu, 0x99u, 0xf1u, 0x50u,
    0xaeu, 0x7cu, 0x13u, 0x38u, 0x8cu, 0x82u, 0xb6u, 0xbeu, 0x0cu, 0x07u, 0xb1u, 0xb8u,
    0xd9u, 0x0du, 0x26u, 0x85u, 0x3eu, 0x84u, 0x37u, 0x4bu, 0xbdu, 0xc8u, 0x2bu, 0xecu,
    0xdbu, 0x97u, 0x8cu, 0xa3u, 0x79u, 0x2fu, 0x47u, 0x24u, 0x24u, 0x10u, 0x6au, 0x25u,
    0x78u, 0x01u, 0x27u, 0x52u, 0xc1u, 0x19u, 0x38u, 0xfcu, 0xf6u, 0x0au, 0x41u, 0xdfu,
    0x75u, 0xffu, 0x7cu, 0xf9u, 0x47u,
};

/* confirmP = HMAC(KcA, shareV) = HMAC(KcA, Y), sent by the prover (A). */
static const uint8_t vec_confirmP[32] =
{
    0x71u, 0xd9u, 0x41u, 0x27u, 0x79u, 0xb6u, 0xc4u, 0x5au, 0x2cu, 0x61u, 0x5cu, 0x9du,
    0xf3u, 0xf1u, 0xfdu, 0x93u, 0xdcu, 0x0au, 0xafu, 0x63u, 0x10u, 0x4du, 0xa8u, 0xecu,
    0xe4u, 0xaau, 0x1bu, 0x5au, 0x3au, 0x41u, 0x5fu, 0xeau,
};

/* confirmV = HMAC(KcB, shareP) = HMAC(KcB, X), sent by the verifier (B). */
static const uint8_t vec_confirmV[32] =
{
    0x09u, 0x5du, 0xc0u, 0x40u, 0x03u, 0x55u, 0xccu, 0x23u, 0x3fu, 0xdeu, 0x74u, 0x37u,
    0x81u, 0x18u, 0x15u, 0xb3u, 0xc1u, 0x52u, 0x4au, 0xaeu, 0x80u, 0xfdu, 0x4eu, 0x68u,
    0x10u, 0xcfu, 0x53u, 0x1cu, 0xf1u, 0x1du, 0x20u, 0xe3u,
};

/* Ke, the shared secret, output directly from Hash(TT) with no further KDF. */
static const uint8_t vec_Ke[16] =
{
    0xeau, 0x32u, 0x76u, 0xd6u, 0x83u, 0x34u, 0x57u, 0x60u, 0x97u, 0xe0u, 0x4bu, 0x19u,
    0xeeu, 0x5au, 0x3au, 0x8bu,
};


/* Workarea sizes, sized identically to the other SPAKE2+ examples. */
#define MAX_CPUWA_SIZE  MCUXCLSPAKE2P_WA_CPU_SIZE
#define MAX_PKCWA_SIZE  MCUXCLSPAKE2P_WA_PKC_SIZE

/**
 * Exercises the draft-02 test vector via the standalone mcuxClSpake2p API,
 * running both the Prover and Verifier logic against each other in-process.
 * @retval MCUXCLEXAMPLE_STATUS_OK    The example code completed successfully
 * @retval MCUXCLEXAMPLE_STATUS_ERROR The example code failed
 */
MCUXCLEXAMPLE_FUNCTION(mcuxClSpake2p_Draft02_P256_example)
{
    mcuxClSession_Descriptor_t sessionDesc;
    mcuxClSession_Handle_t pSession = &sessionDesc;
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_SESSION(pSession, MAX_CPUWA_SIZE, MAX_PKCWA_SIZE);

#if defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_256)
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_RNG(pSession, MCUXCLRANDOMMODES_CTR_DRBG_AES256_CONTEXT_SIZE, mcuxClRandomModes_Mode_CtrDrbg_AES256_DRG3);
#elif defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_128)
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_RNG(pSession, MCUXCLRANDOMMODES_CTR_DRBG_AES128_CONTEXT_SIZE, mcuxClRandomModes_Mode_CtrDrbg_AES128_DRG3);
#else
    #error "Example not supported for target"
#endif

    uint8_t proverBlob[MCUXCLSPAKE2P_P256_SIZE_PROVER_BLOB];
    uint8_t verifierBlob[MCUXCLSPAKE2P_P256_SIZE_VERIFIER_BLOB];
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W0(proverBlob), vec_w0, sizeof(vec_w0));
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W1(proverBlob), vec_w1, sizeof(vec_w1));
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W0(verifierBlob), vec_w0, sizeof(vec_w0));
    (void) memcpy(MCUXCLSPAKE2P_BLOB_L(verifierBlob), vec_L, sizeof(vec_L));

    mcuxClSpake2p_Context_t proverCtx;
    mcuxClSpake2p_Context_t verifierCtx;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_init,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_init(pSession, &proverCtx,
            MCUXCLSPAKE2P_VARIANT_MATTER, MCUXCLSPAKE2P_ROLE_PROVER, proverBlob, sizeof(proverBlob))
    );
    
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_init,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_init(pSession, &verifierCtx,
            MCUXCLSPAKE2P_VARIANT_MATTER, MCUXCLSPAKE2P_ROLE_VERIFIER, verifierBlob, sizeof(verifierBlob))
    );

    /* setContext now stores pData raw for every variant, including
     * #MCUXCLSPAKE2P_VARIANT_MATTER; see its doc comment. draft-02 Appendix
     * B vector 4's Context is embedded in TT raw (just len(Context)||
     * Context, no hashing), so it can be passed directly. */
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setContext,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_setContext(pSession, &proverCtx, vec_context, sizeof(vec_context))
    );
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setContext,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_setContext(pSession, &verifierCtx, vec_context, sizeof(vec_context))
    );

    /* Vector 4 uses empty A/B identities, matching [MATTER]'s fixed
     * empty-identity transcript - do not call mcuxClSpake2p_setIdentity. */

    /* Stand in for the prover's mcuxClSpake2p_generateShare, which cannot
     * reproduce the vector's fixed share (see below). The verifier stays in
     * MCUXCLSPAKE2P_PHASE_SETUP, so it processes the prover's share first, as
     * mandated by #mcuxClSpake2p_Phase_t. */
    proverCtx.phase = MCUXCLSPAKE2P_PHASE_SHARE_GENERATED;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_processShare,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_processShare(pSession, &proverCtx, vec_shareV, sizeof(vec_shareV)));

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_processShare,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_processShare(pSession, &verifierCtx, vec_shareP, sizeof(vec_shareP)));

    /* Overwrite the "own" share and ephemeral scalar with the vector's fixed
     * values, exactly as mcuxClSpake2p_Rfc9383_P256_example.c does;
     * mcuxClSpake2p_generateShare always draws a fresh scalar, so it cannot
     * be used to reproduce a fixed vector's shareP/shareV deterministically. */
    (void) memcpy(proverCtx.ephemeralScalar, vec_x, sizeof(vec_x));
    (void) memcpy(proverCtx.shareP, vec_shareP, sizeof(vec_shareP));
    (void) memcpy(verifierCtx.ephemeralScalar, vec_y, sizeof(vec_y));
    (void) memcpy(verifierCtx.shareV, vec_shareV, sizeof(vec_shareV));

    /* Stand in for the verifier's mcuxClSpake2p_generateShare. */
    verifierCtx.phase = MCUXCLSPAKE2P_PHASE_SHARES_EXCHANGED;

    uint8_t confirmOutP[MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256];
    uint8_t confirmOutV[MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256];
    uint32_t confirmOutLen = MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_generateConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_generateConfirm(pSession, &verifierCtx, confirmOutV, &confirmOutLen));
    if (sizeof(confirmOutV) != confirmOutLen
        || !mcuxClCore_assertEqual(confirmOutV, vec_confirmV, sizeof(vec_confirmV)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_verifyConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_verifyConfirm(pSession, &proverCtx, confirmOutV, confirmOutLen));

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_generateConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_generateConfirm(pSession, &proverCtx, confirmOutP, &confirmOutLen));
    if (sizeof(confirmOutP) != confirmOutLen
        || !mcuxClCore_assertEqual(confirmOutP, vec_confirmP, sizeof(vec_confirmP)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_verifyConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_verifyConfirm(pSession, &verifierCtx, confirmOutP, confirmOutLen));

    uint8_t sharedKeyP[MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER];
    uint8_t sharedKeyV[MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER];
    uint32_t sharedKeyLen = MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_getSharedKey,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_getSharedKey(pSession, &proverCtx, sharedKeyP, &sharedKeyLen));
    if (sizeof(sharedKeyP) != sharedKeyLen
        || !mcuxClCore_assertEqual(sharedKeyP, vec_Ke, sizeof(vec_Ke)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_getSharedKey,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_getSharedKey(pSession, &verifierCtx, sharedKeyV, &sharedKeyLen));
    if (sizeof(sharedKeyV) != sharedKeyLen
        || !mcuxClCore_assertEqual(sharedKeyV, vec_Ke, sizeof(vec_Ke)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    (void) mcuxClSpake2p_abort(pSession, &proverCtx);
    (void) mcuxClSpake2p_abort(pSession, &verifierCtx);

    return MCUXCLEXAMPLE_STATUS_OK;
}
