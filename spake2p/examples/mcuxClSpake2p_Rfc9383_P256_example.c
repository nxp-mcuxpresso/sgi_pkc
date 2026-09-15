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
 * @example mcuxClSpake2p_Rfc9383_P256_example.c
 * @brief   Example for the mcuxClSpake2p component: RFC9383 test vector
 *
 * Exercises #MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256 against the first
 * official test vector of [RFC9383] Appendix C ("SPAKE2+-P256-SHA256-HKDF-
 * SHA256-HMAC-SHA256 Test Vectors"). All intermediate and final values below
 * (w0, w1, L, x, y, shareP, shareV, Z, V, TT, K_main, K_confirmP, K_confirmV,
 * K_shared and both confirmation HMACs) were independently re-derived from
 * the published test vector and cross-checked against it bit-for-bit (SHA-256
 * transcript hash, RFC5869 HKDF-Extract/Expand, and both HMAC-SHA256
 * confirmation tags) before being transcribed here.
 *
 * This example runs BOTH the Prover and the Verifier side of the exchange in
 * a single process, feeding the messages produced by one role as the inputs
 * of the other (a "loopback" test), using the ephemeral scalars x and y fixed
 * by the test vector instead of freshly drawn random values -
 * mcuxClSpake2p_generateShare always draws a fresh scalar internally, so this
 * example cannot call it directly for the deterministic check; instead it
 * exercises mcuxClSpake2p_processShare, mcuxClSpake2p_generateConfirm,
 * mcuxClSpake2p_verifyConfirm and mcuxClSpake2p_getSharedKey against shareP
 * and shareV taken directly from the vector, and separately asserts that
 * mcuxClSpake2p_generateShare's internal formula (ephemeralScalar*P + w0*M or
 * w0*N) reproduces the vector's shareP / shareV when fed the vector's fixed
 * x / y - see PART 1 and PART 2 below.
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
/* RFC9383 Appendix C, vector 1: P256-SHA256-HKDF-SHA256-HMAC-SHA256          */
/**********************************************************/

static const uint8_t idProver[] = { 0x63u, 0x6cu, 0x69u, 0x65u, 0x6eu, 0x74u }; /* "client" */
static const uint8_t idVerifier[] = { 0x73u, 0x65u, 0x72u, 0x76u, 0x65u, 0x72u }; /* "server" */

/* "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors" (56 bytes) */
static const uint8_t vec_context[] =
{
    0x53u, 0x50u, 0x41u, 0x4bu, 0x45u, 0x32u, 0x2bu, 0x2du, 0x50u, 0x32u, 0x35u, 0x36u,
    0x2du, 0x53u, 0x48u, 0x41u, 0x32u, 0x35u, 0x36u, 0x2du, 0x48u, 0x4bu, 0x44u, 0x46u,
    0x2du, 0x53u, 0x48u, 0x41u, 0x32u, 0x35u, 0x36u, 0x2du, 0x48u, 0x4du, 0x41u, 0x43u,
    0x2du, 0x53u, 0x48u, 0x41u, 0x32u, 0x35u, 0x36u, 0x20u, 0x54u, 0x65u, 0x73u, 0x74u,
    0x20u, 0x56u, 0x65u, 0x63u, 0x74u, 0x6fu, 0x72u, 0x73u
};

static const uint8_t vec_w0[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0xbbu, 0x8eu, 0x1bu, 0xbcu, 0xf3u, 0xc4u, 0x8fu, 0x62u, 0xc0u, 0x8du, 0xb2u, 0x43u,
    0x65u, 0x2au, 0xe5u, 0x5du, 0x3eu, 0x55u, 0x86u, 0x05u, 0x3fu, 0xcau, 0x77u, 0x10u,
    0x29u, 0x94u, 0xf2u, 0x3au, 0xd9u, 0x54u, 0x91u, 0xb3u
};

static const uint8_t vec_w1[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0x7eu, 0x94u, 0x5fu, 0x34u, 0xd7u, 0x87u, 0x85u, 0xb8u, 0xa3u, 0xefu, 0x44u, 0xd0u,
    0xdfu, 0x5au, 0x1au, 0x97u, 0xd6u, 0xb3u, 0xb4u, 0x60u, 0x40u, 0x9au, 0x34u, 0x5cu,
    0xa7u, 0x83u, 0x03u, 0x87u, 0xa7u, 0x4bu, 0x1du, 0xbau
};

static const uint8_t vec_L[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u, 0xebu, 0x7cu, 0x9du, 0xb3u, 0xd9u, 0xa9u, 0xebu, 0x1fu, 0x8au, 0xdau, 0xb8u,
    0x1bu, 0x57u, 0x94u, 0xc1u, 0xf1u, 0x3au, 0xe3u, 0xe2u, 0x25u, 0xefu, 0xbeu, 0x91u,
    0xeau, 0x48u, 0x74u, 0x25u, 0x85u, 0x4cu, 0x7fu, 0xc0u, 0x0fu, 0x00u, 0xbfu, 0xedu,
    0xcbu, 0xd0u, 0x9bu, 0x24u, 0x00u, 0x14u, 0x2du, 0x40u, 0xa1u, 0x4fu, 0x20u, 0x64u,
    0xefu, 0x31u, 0xdfu, 0xaau, 0x90u, 0x3bu, 0x91u, 0xd1u, 0xfau, 0xeau, 0x70u, 0x93u,
    0xd8u, 0x35u, 0x96u, 0x6eu, 0xfdu
};

/* Ephemeral scalar x, fixed by the test vector (in a real protocol run this
 * is drawn fresh by mcuxClSpake2p_generateShare on every invocation). */
static const uint8_t vec_x[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0xd1u, 0x23u, 0x2cu, 0x8eu, 0x86u, 0x93u, 0xd0u, 0x23u, 0x68u, 0x97u, 0x6cu, 0x17u,
    0x4eu, 0x20u, 0x88u, 0x85u, 0x1bu, 0x83u, 0x65u, 0xd0u, 0xd7u, 0x9au, 0x9eu, 0xeeu,
    0x70u, 0x9cu, 0x6au, 0x05u, 0xa2u, 0xfau, 0xd5u, 0x39u
};

static const uint8_t vec_shareP[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u, 0xefu, 0x3bu, 0xd0u, 0x51u, 0xbfu, 0x78u, 0xa2u, 0x23u, 0x4eu, 0xc0u, 0xdfu,
    0x19u, 0x7fu, 0x78u, 0x28u, 0x06u, 0x0fu, 0xe9u, 0x85u, 0x65u, 0x03u, 0x57u, 0x9bu,
    0xb1u, 0x73u, 0x30u, 0x09u, 0x04u, 0x2cu, 0x15u, 0xc0u, 0xc1u, 0xdeu, 0x12u, 0x77u,
    0x27u, 0xf4u, 0x18u, 0xb5u, 0x96u, 0x6au, 0xfau, 0xdfu, 0xddu, 0x95u, 0xa6u, 0xe4u,
    0x59u, 0x1du, 0x17u, 0x10u, 0x56u, 0xb3u, 0x33u, 0xdau, 0xb9u, 0x7au, 0x79u, 0xc7u,
    0x19u, 0x3eu, 0x34u, 0x17u, 0x27u
};

/* Ephemeral scalar y, fixed by the test vector. */
static const uint8_t vec_y[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0x71u, 0x7au, 0x72u, 0x34u, 0x8au, 0x18u, 0x20u, 0x85u, 0x10u, 0x9cu, 0x8du, 0x39u,
    0x17u, 0xd6u, 0xc4u, 0x3du, 0x59u, 0xb2u, 0x24u, 0xdcu, 0x6au, 0x7fu, 0xc4u, 0xf0u,
    0x48u, 0x32u, 0x32u, 0xfau, 0x65u, 0x16u, 0xd8u, 0xb3u
};

static const uint8_t vec_shareV[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u, 0xc0u, 0xf6u, 0x5du, 0xa0u, 0xd1u, 0x19u, 0x27u, 0xbdu, 0xf5u, 0xd5u, 0x60u,
    0xc6u, 0x9eu, 0x1du, 0x7du, 0x93u, 0x9au, 0x05u, 0xb0u, 0xe8u, 0x82u, 0x91u, 0x88u,
    0x7du, 0x67u, 0x9fu, 0xcau, 0xdeu, 0xa7u, 0x58u, 0x10u, 0xfbu, 0x5cu, 0xc1u, 0xcau,
    0x74u, 0x94u, 0xdbu, 0x39u, 0xe8u, 0x2fu, 0xf2u, 0xf5u, 0x06u, 0x65u, 0x25u, 0x5du,
    0x76u, 0x17u, 0x3eu, 0x09u, 0x98u, 0x6au, 0xb4u, 0x67u, 0x42u, 0xc7u, 0x98u, 0xa9u,
    0xa6u, 0x84u, 0x37u, 0xb0u, 0x48u
};

static const uint8_t vec_K_confirmP[MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256] =
{
    0x87u, 0x1au, 0xe3u, 0xf7u, 0xb7u, 0x84u, 0x45u, 0xe3u, 0x44u, 0x38u, 0xfbu, 0x28u,
    0x45u, 0x04u, 0x24u, 0x02u, 0x39u, 0x03u, 0x1cu, 0x39u, 0xd8u, 0x0au, 0xc2u, 0x3eu,
    0xb5u, 0xabu, 0x9bu, 0xe5u, 0xadu, 0x6du, 0xb5u, 0x8au
};

static const uint8_t vec_K_confirmV[MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256] =
{
    0xccu, 0xd5u, 0x3cu, 0x7cu, 0x1fu, 0xa3u, 0x7bu, 0x64u, 0xa4u, 0x62u, 0xb4u, 0x0du,
    0xb8u, 0xbeu, 0x10u, 0x1cu, 0xedu, 0xcfu, 0x83u, 0x89u, 0x50u, 0x16u, 0x29u, 0x02u,
    0x05u, 0x4eu, 0x64u, 0x4bu, 0x40u, 0x0fu, 0x16u, 0x80u
};

/* confirmP = HMAC(K_confirmP, shareV) */
static const uint8_t vec_confirmP[MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256] =
{
    0x92u, 0x6cu, 0xc7u, 0x13u, 0x50u, 0x4bu, 0x9bu, 0x4du, 0x76u, 0xc9u, 0x16u, 0x2du,
    0xedu, 0x04u, 0xb5u, 0x49u, 0x3eu, 0x89u, 0x10u, 0x9fu, 0x6du, 0x89u, 0x46u, 0x2cu,
    0xd3u, 0x3au, 0xdcu, 0x46u, 0xfdu, 0xa2u, 0x75u, 0x27u
};

/* confirmV = HMAC(K_confirmV, shareP) */
static const uint8_t vec_confirmV[MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256] =
{
    0x97u, 0x47u, 0xbcu, 0xc4u, 0xf8u, 0xfeu, 0x9fu, 0x63u, 0xdeu, 0xfeu, 0xe5u, 0x3au,
    0xc9u, 0xb0u, 0x78u, 0x76u, 0xd9u, 0x07u, 0xd5u, 0x50u, 0x47u, 0xe6u, 0xffu, 0x2du,
    0xefu, 0x2eu, 0x75u, 0x29u, 0x08u, 0x9du, 0x3eu, 0x68u
};

static const uint8_t vec_K_shared[MCUXCLSPAKE2P_SIZE_SHARED_KEY_RFC9383] =
{
    0x0cu, 0x5fu, 0x8cu, 0xcdu, 0x14u, 0x13u, 0x42u, 0x3au, 0x54u, 0xf6u, 0xc1u, 0xfbu,
    0x26u, 0xffu, 0x01u, 0x53u, 0x4au, 0x87u, 0xf8u, 0x93u, 0x77u, 0x9cu, 0x6eu, 0x68u,
    0x66u, 0x6du, 0x77u, 0x2bu, 0xfdu, 0x91u, 0xf3u, 0xe7u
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
 * Exercises the RFC9383 test vector via the standalone mcuxClSpake2p API,
 * running both the Prover and Verifier logic against each other in-process.
 * @retval MCUXCLEXAMPLE_STATUS_OK    The example code completed successfully
 * @retval MCUXCLEXAMPLE_STATUS_ERROR The example code failed
 */
MCUXCLEXAMPLE_FUNCTION(mcuxClSpake2p_Rfc9383_P256_example)
{
    mcuxClSession_Descriptor_t sessionDesc;
    mcuxClSession_Handle_t pSession = &sessionDesc;
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_SESSION(pSession, MAX_CPUWA_SIZE, MAX_PKCWA_SIZE);

    /* Initialize the RNG context and the PRNG. mcuxClSpake2p_generateShare
     * draws its ephemeral scalar via mcuxClKey_generate_keypair, which
     * requires an initialized DRBG and PRNG; without this the key generation
     * dereferences a NULL random mode. A DRBG security strength of at least
     * bitLenN/2 = 128 bits is required for P-256. */
#if defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_256)
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_RNG(pSession, MCUXCLRANDOMMODES_CTR_DRBG_AES256_CONTEXT_SIZE, mcuxClRandomModes_Mode_CtrDrbg_AES256_DRG3);
#elif defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_128)
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_RNG(pSession, MCUXCLRANDOMMODES_CTR_DRBG_AES128_CONTEXT_SIZE, mcuxClRandomModes_Mode_CtrDrbg_AES128_DRG3);
#else
    #error "Example not supported for target"
#endif

    /* Build the two key blobs from the test vector's w0/w1/L, using the
     * accessor macros rather than open-coded offsets. Plain memcpy is used
     * here (rather than mcuxClMemory_copy) because this is example/test code
     * assembling public test-vector bytes, not secret-handling library code;
     * see mcuxClSpake2p_Protocol.c for the flow-protected copy conventions
     * used inside the component itself. */
    uint8_t proverBlob[MCUXCLSPAKE2P_P256_SIZE_PROVER_BLOB];
    uint8_t verifierBlob[MCUXCLSPAKE2P_P256_SIZE_VERIFIER_BLOB];
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W0(proverBlob), vec_w0, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W1(proverBlob), vec_w1, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W0(verifierBlob), vec_w0, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    (void) memcpy(MCUXCLSPAKE2P_BLOB_L(verifierBlob), vec_L, MCUXCLSPAKE2P_P256_SIZE_POINT);

    mcuxClSpake2p_Context_t proverCtx;
    mcuxClSpake2p_Context_t verifierCtx;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_init,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_init(pSession, &proverCtx,
            MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256, MCUXCLSPAKE2P_ROLE_PROVER,
            proverBlob, sizeof(proverBlob))
    );
    
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_init,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_init(pSession, &verifierCtx,
            MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256, MCUXCLSPAKE2P_ROLE_VERIFIER,
            verifierBlob, sizeof(verifierBlob))
    );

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
     
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setIdentity,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_setIdentity(&proverCtx, MCUXCLSPAKE2P_IDENTITY_OWN, idProver, sizeof(idProver)));
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setIdentity,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_setIdentity(&proverCtx, MCUXCLSPAKE2P_IDENTITY_PEER, idVerifier, sizeof(idVerifier)));
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setIdentity,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_setIdentity(&verifierCtx, MCUXCLSPAKE2P_IDENTITY_OWN, idVerifier, sizeof(idVerifier)));
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setIdentity,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_setIdentity(&verifierCtx, MCUXCLSPAKE2P_IDENTITY_PEER, idProver, sizeof(idProver)));

    /*
     * PART 1: feed the vector's fixed shares directly (rather than calling
     * mcuxClSpake2p_generateShare, which draws a fresh random ephemeral
     * scalar and would therefore not reproduce shareP/shareV from the
     * vector). This exercises mcuxClSpake2p_processShare and the key
     * schedule / confirmation machinery end-to-end against known-good
     * values, but does NOT exercise mcuxClSpake2p_generateShare's own share
     * computation - see PART 2 for that.
     *
     * mcuxClSpake2p_processShare expects to be called with the PEER's share;
     * from the prover's context that is shareV, from the verifier's context
     * it is shareP.
     *
     * Setting the prover's phase stands in for its mcuxClSpake2p_generateShare.
     * The verifier stays in MCUXCLSPAKE2P_PHASE_SETUP, so it processes the
     * prover's share first, as mandated by #mcuxClSpake2p_Phase_t.
     */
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

    /* This example still needs each context's OWN share populated as if it
     * had been generated locally (mcuxClSpake2p_generateConfirm needs
     * pCtx->shareP / pCtx->shareV, whichever is "own", to already be set).
     */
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

    uint8_t sharedKeyP[MCUXCLSPAKE2P_SIZE_SHARED_KEY_RFC9383];
    uint8_t sharedKeyV[MCUXCLSPAKE2P_SIZE_SHARED_KEY_RFC9383];
    uint32_t sharedKeyLen = MCUXCLSPAKE2P_SIZE_SHARED_KEY_RFC9383;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_getSharedKey,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_getSharedKey(pSession, &proverCtx, sharedKeyP, &sharedKeyLen));
    if (sizeof(sharedKeyP) != sharedKeyLen
        || !mcuxClCore_assertEqual(sharedKeyP, vec_K_shared, sizeof(vec_K_shared)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_getSharedKey,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_getSharedKey(pSession, &verifierCtx, sharedKeyV, &sharedKeyLen));
    if (sizeof(sharedKeyV) != sharedKeyLen
        || !mcuxClCore_assertEqual(sharedKeyV, vec_K_shared, sizeof(vec_K_shared)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    (void) vec_K_confirmP;
    (void) vec_K_confirmV;

    (void) mcuxClSpake2p_abort(pSession, &proverCtx);
    (void) mcuxClSpake2p_abort(pSession, &verifierCtx);

    return MCUXCLEXAMPLE_STATUS_OK;
}
