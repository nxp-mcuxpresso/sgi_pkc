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
 * @example mcuxClSpake2p_CCC_P256_example.c
 * @brief   Example for the mcuxClSpake2p component: CCC Digital Key variant
 *
 * Exercises #MCUXCLSPAKE2P_VARIANT_CCC, i.e. the SPAKE2+ flavor of the Car
 * Connectivity Consortium Digital Key Technical Specification v4.1.0,
 * Appendix D ("Owner Pairing Test Vectors"). All values below (w0, w1, L,
 * x, y, X, Y, K1, K2, M1, M2, K = CK || SK) are the official published test
 * vectors from [CCC] Appendix D.2 through D.10, and were independently
 * re-derived and confirmed bit-for-bit before being transcribed here
 * (w0/w1 from z0/z1 mod (n-1) + 1; L = w1*G; K1/K2 from HKDF-SHA256 with the
 * documented info string and a zero salt per RFC5869; M1/M2 from
 * CMAC-AES-128).
 *
 * This component does not implement the SPAKE2+ registration phase (see
 * mcuxClSpake2p_Constants.c); w0/w1/L are taken directly from the vector.
 *
 * mcuxClSpake2p_generateShare always draws a fresh ephemeral scalar
 * internally, so - like the RFC9383 example - this example cannot call it
 * directly to reproduce the vector's X/Y (which use the fixed x/y of D.4/
 * D.5). Instead it feeds X/Y as the peer's share via
 * mcuxClSpake2p_processShare on both sides and exercises
 * mcuxClSpake2p_generateConfirm / mcuxClSpake2p_verifyConfirm /
 * mcuxClSpake2p_getSharedKey against the vector's published K1/K2/M1/M2/K.
 * A deliberately corrupted M1 is also checked to be rejected.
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
/* [CCC] Appendix D, "Owner Pairing Test Vectors"                            */
/**********************************************************/

/* D.2: w0 = (z0 mod (n-1)) + 1 */
static const uint8_t vec_w0[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0xE4u, 0x33u, 0xABu, 0x43u, 0x42u, 0x83u, 0x20u, 0xB2u,
    0x4Fu, 0xABu, 0x82u, 0xF9u, 0x15u, 0xD1u, 0xDBu, 0x11u,
    0x4Au, 0xCDu, 0x72u, 0xF8u, 0xA4u, 0xBFu, 0x4Fu, 0xBFu,
    0x3Cu, 0x71u, 0x2Bu, 0x94u, 0xBCu, 0xC2u, 0xF0u, 0x13u
};

/* D.2: w1 = (z1 mod (n-1)) + 1 */
static const uint8_t vec_w1[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0x44u, 0x36u, 0x3Du, 0x15u, 0x7Fu, 0x47u, 0x12u, 0x21u,
    0xB1u, 0xE7u, 0x5Eu, 0x59u, 0x6Fu, 0xF4u, 0x71u, 0x4Au,
    0x71u, 0x2Bu, 0x95u, 0x78u, 0x30u, 0x16u, 0x65u, 0xD8u,
    0x4Eu, 0xC1u, 0x70u, 0x04u, 0x95u, 0x25u, 0x23u, 0xA8u
};

/* D.3: L = w1 * G, SEC1 uncompressed */
static const uint8_t vec_L[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u, 0xFFu, 0x69u, 0xEBu, 0x60u, 0x86u, 0x93u, 0x8Bu,
    0x3Cu, 0xCEu, 0x2Cu, 0x9Eu, 0x64u, 0xDCu, 0xACu, 0xEAu,
    0x1Au, 0x92u, 0x59u, 0x18u, 0xE7u, 0x5Eu, 0x8Cu, 0x17u,
    0x94u, 0x8Du, 0x31u, 0x63u, 0x22u, 0xD3u, 0x70u, 0x12u,
    0x3Fu, 0x69u, 0x13u, 0x2Au, 0xEDu, 0x73u, 0x98u, 0x91u,
    0x9Eu, 0x6Eu, 0x66u, 0x14u, 0xF7u, 0x62u, 0x7Bu, 0x0Au,
    0x54u, 0x06u, 0x0Cu, 0x5Au, 0x8Cu, 0x0Du, 0x93u, 0xD2u,
    0x75u, 0x41u, 0x66u, 0xABu, 0x10u, 0xFEu, 0xA6u, 0xA8u,
    0xFFu
};

/* D.4: x, the device's (prover's) ephemeral scalar. */
static const uint8_t vec_x[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
    0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu,
    0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
    0x18u, 0x19u, 0x1Au, 0x1Bu, 0x1Cu, 0x1Du, 0x1Eu, 0x1Fu
};

/* D.4: X = x * G + w0 * M, the device's (prover's) share. */
static const uint8_t vec_X[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u, 0xF4u, 0x45u, 0x55u, 0x20u, 0x7Au, 0x61u, 0x7Fu,
    0xD9u, 0x09u, 0x00u, 0xDBu, 0xA5u, 0xC8u, 0xE6u, 0xF8u,
    0x1Eu, 0xDDu, 0xBDu, 0x87u, 0x59u, 0x08u, 0x73u, 0xA6u,
    0x3Bu, 0x90u, 0x57u, 0xDDu, 0xA9u, 0xF1u, 0x38u, 0xDBu,
    0xC1u, 0x6Fu, 0x45u, 0x31u, 0x95u, 0xF6u, 0x45u, 0x2Cu,
    0xE7u, 0x1Du, 0x39u, 0x90u, 0x52u, 0x43u, 0x59u, 0x52u,
    0xB8u, 0x9Au, 0x10u, 0xB9u, 0x27u, 0x43u, 0x55u, 0x74u,
    0xF5u, 0xE3u, 0x70u, 0x7Eu, 0xAEu, 0x03u, 0x1Cu, 0x40u,
    0xE0u
};

/* D.5: y, the vehicle's (verifier's) ephemeral scalar. */
static const uint8_t vec_y[MCUXCLSPAKE2P_P256_SIZE_SCALAR] =
{
    0xF1u, 0xE1u, 0xD1u, 0xC1u, 0xB1u, 0xA1u, 0x91u, 0x81u,
    0x71u, 0x61u, 0x51u, 0x41u, 0x31u, 0x21u, 0x11u, 0x01u,
    0xF0u, 0xE0u, 0xD0u, 0xC0u, 0xB0u, 0xA0u, 0x90u, 0x80u,
    0x70u, 0x60u, 0x50u, 0x40u, 0x30u, 0x20u, 0x10u, 0x00u
};

/* D.5: Y = y * G + w0 * N, the vehicle's (verifier's) share. */
static const uint8_t vec_Y[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u, 0xB6u, 0xFDu, 0xAFu, 0x3Fu, 0x69u, 0x49u, 0x86u,
    0x9Du, 0x68u, 0xF6u, 0x67u, 0x10u, 0x8Bu, 0x75u, 0xE4u,
    0xCEu, 0x74u, 0x84u, 0x7Eu, 0x89u, 0x53u, 0xD1u, 0xE3u,
    0xC6u, 0xAAu, 0xE2u, 0x16u, 0x99u, 0xE8u, 0x02u, 0x72u,
    0x11u, 0xC2u, 0xD9u, 0xB2u, 0xB2u, 0xA9u, 0x06u, 0xCCu,
    0x7Eu, 0xA7u, 0x02u, 0x07u, 0x15u, 0xDEu, 0xC4u, 0x4Eu,
    0x95u, 0x65u, 0x9Eu, 0x3Fu, 0xC8u, 0x99u, 0x4Fu, 0x63u,
    0x5Bu, 0x95u, 0xE7u, 0xC9u, 0xEAu, 0x5Cu, 0x36u, 0x2Cu,
    0xBEu
};

/* D.9: Info = "ConfirmationKeys" || Tag 5Bh (agreed protocol version,
 * 4 bytes) || Tag 5Ch (SPAKE2+ REQUEST protocol version list, 6 bytes),
 * i.e. the bytes passed to mcuxClSpake2p_setContext for this variant.
 * Byte values taken verbatim from [CCC] Appendix D.9's "Info" parameter:
 * "5b020101" and "5c0401010100". */
static const uint8_t vec_context[] =
{
    0x5Bu, 0x02u, 0x01u, 0x01u,                   /* "5b020101" */
    0x5Cu, 0x04u, 0x01u, 0x01u, 0x01u, 0x00u       /* "5c0401010100" */
};

/* D.10: M1 = CMAC(K1, X), computed by the vehicle (verifier), verified by
 * the device (prover). */
static const uint8_t vec_M1[MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128] =
{
    0x11u, 0x0Du, 0x49u, 0xF8u, 0xC5u, 0xA8u, 0x96u, 0xE1u,
    0x1Du, 0x4Du, 0xDEu, 0x4Cu, 0x3Bu, 0x97u, 0x04u, 0xD2u
};

/* D.10: M2 = CMAC(K2, Y), computed by the device (prover), verified by
 * the vehicle (verifier). */
static const uint8_t vec_M2[MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128] =
{
    0x23u, 0xD1u, 0xA6u, 0x18u, 0xADu, 0x3Au, 0xCBu, 0xFDu,
    0x7Au, 0x9Bu, 0xD1u, 0x9Fu, 0xD1u, 0x73u, 0x71u, 0x07u
};

/* D.8: K = CK || SK, the shared secret returned by mcuxClSpake2p_getSharedKey. */
static const uint8_t vec_K[MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC] =
{
    0x38u, 0x1Fu, 0xC4u, 0x48u, 0x94u, 0xAEu, 0xDCu, 0x0Fu,
    0xD3u, 0x72u, 0x57u, 0xFDu, 0xCAu, 0x76u, 0x3Eu, 0xE4u,
    0x9Fu, 0x69u, 0x50u, 0x17u, 0xBAu, 0x5Eu, 0x1Du, 0xF7u,
    0x4Au, 0x1Bu, 0x8Bu, 0xBFu, 0x27u, 0xFEu, 0x1Eu, 0x0Du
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
 * Runs a full CCC-variant SPAKE2+ exchange between a Prover (device) and a
 * Verifier (vehicle) using the fixed X/Y shares of [CCC] Appendix D, and
 * checks both the positive (matching K, successful confirmation) and
 * negative (corrupted confirmation value rejected) cases against the
 * published K1/K2/M1/M2/K values.
 *
 * @retval MCUXCLEXAMPLE_STATUS_OK    The example code completed successfully
 * @retval MCUXCLEXAMPLE_STATUS_ERROR The example code failed
 */
MCUXCLEXAMPLE_FUNCTION(mcuxClSpake2p_CCC_P256_example)
{
    mcuxClSession_Descriptor_t sessionDesc;
    mcuxClSession_Handle_t pSession = &sessionDesc;
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_SESSION(pSession, MAX_CPUWA_SIZE, MAX_PKCWA_SIZE);

    /* Initialize the RNG context and the PRNG. mcuxClSpake2p_generateShare
     * draws its ephemeral scalar via mcuxClKey_generate_keypair, which
     * requires an initialized DRBG and PRNG; without this the key generation
     * dereferences a NULL random mode. A DRBG security strength of at least
     * bitLenN/2 = 128 bits is required for P-256. [CCC] section 18.1
     * additionally requires the scalar to be redrawn if the resulting share is
     * the point at infinity, which mcuxClSpake2p_generateShare handles. */
#if defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_256)
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_RNG(pSession, MCUXCLRANDOMMODES_CTR_DRBG_AES256_CONTEXT_SIZE, mcuxClRandomModes_Mode_CtrDrbg_AES256_DRG3);
#elif defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_128)
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_RNG(pSession, MCUXCLRANDOMMODES_CTR_DRBG_AES128_CONTEXT_SIZE, mcuxClRandomModes_Mode_CtrDrbg_AES128_DRG3);
#else
    #error "Example not supported for target"
#endif

    uint8_t proverBlob[MCUXCLSPAKE2P_P256_SIZE_PROVER_BLOB];    /* device */
    uint8_t verifierBlob[MCUXCLSPAKE2P_P256_SIZE_VERIFIER_BLOB]; /* vehicle */
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W0(proverBlob), vec_w0, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W1(proverBlob), vec_w1, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    (void) memcpy(MCUXCLSPAKE2P_BLOB_W0(verifierBlob), vec_w0, MCUXCLSPAKE2P_P256_SIZE_SCALAR);
    (void) memcpy(MCUXCLSPAKE2P_BLOB_L(verifierBlob), vec_L, MCUXCLSPAKE2P_P256_SIZE_POINT);

    mcuxClSpake2p_Context_t deviceCtx;   /* prover */
    mcuxClSpake2p_Context_t vehicleCtx;  /* verifier */

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_init,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_init(pSession, &deviceCtx,
            MCUXCLSPAKE2P_VARIANT_CCC, MCUXCLSPAKE2P_ROLE_PROVER, proverBlob, sizeof(proverBlob))
    );
    
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_init,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_init(pSession, &vehicleCtx,
            MCUXCLSPAKE2P_VARIANT_CCC, MCUXCLSPAKE2P_ROLE_VERIFIER, verifierBlob, sizeof(verifierBlob))
    );

    /* [CCC]'s transcript TT has no context field, but the confirmation-key
     * HKDF info string does include the TLV 5Bh || 5Ch bytes - both sides
     * must supply the SAME bytes here, matching [CCC] Appendix D.9. */
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setContext,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_setContext(pSession,&deviceCtx, vec_context, sizeof(vec_context))
    );
    
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_setContext,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_setContext(pSession, &vehicleCtx, vec_context, sizeof(vec_context))
    );

    /* [CCC] has no identity fields - do not call mcuxClSpake2p_setIdentity
     * for this variant, see its documentation. */

    /*
     * mcuxClSpake2p_generateShare always draws a fresh ephemeral scalar
     * internally, so - like the RFC9383 example - this example cannot call
     * it directly to reproduce the vector's fixed X/Y (computed in [CCC]
     * D.4/D.5 from fixed x/y). Feed X/Y as the peer's share via
     * mcuxClSpake2p_processShare on both sides; this alone is NOT enough to
     * reproduce the vector, since each context's OWN share and ephemeral
     * scalar (needed by the key schedule's Z/V computation) are still zero
     * from mcuxClSpake2p_init - they are seeded directly below, exactly as
     * mcuxClSpake2p_Rfc9383_P256_example.c does.
     *
     * mcuxClSpake2p_processShare expects to be called with the PEER's
     * share: from the device's (prover's) context that is Y, from the
     * vehicle's (verifier's) context it is X.
     *
     * Setting the device's phase stands in for its mcuxClSpake2p_generateShare.
     * The vehicle stays in MCUXCLSPAKE2P_PHASE_SETUP, so it processes X
     * first, as mandated by #mcuxClSpake2p_Phase_t.
     */
    deviceCtx.phase = MCUXCLSPAKE2P_PHASE_SHARE_GENERATED;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_processShare,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_processShare(pSession, &deviceCtx, vec_Y, sizeof(vec_Y)));
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_processShare,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_processShare(pSession, &vehicleCtx, vec_X, sizeof(vec_X)));

    /* Seed each context's OWN share and ephemeral scalar from [CCC] D.4/D.5. */
    (void) memcpy(deviceCtx.ephemeralScalar, vec_x, sizeof(vec_x));
    (void) memcpy(deviceCtx.shareP, vec_X, sizeof(vec_X));
    (void) memcpy(vehicleCtx.ephemeralScalar, vec_y, sizeof(vec_y));
    (void) memcpy(vehicleCtx.shareV, vec_Y, sizeof(vec_Y));

    /* Stand in for the vehicle's mcuxClSpake2p_generateShare. */
    vehicleCtx.phase = MCUXCLSPAKE2P_PHASE_SHARES_EXCHANGED;

    /* M1: computed by the vehicle (verifier), verified by the device
     * (prover). Checked against the published value. */
    uint8_t M1[MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128];
    uint32_t confirmLen = MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_generateConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_generateConfirm(pSession, &vehicleCtx, M1, &confirmLen));
    if (MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128 != confirmLen
        || !mcuxClCore_assertEqual(M1, vec_M1, sizeof(vec_M1)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Negative check: a corrupted M1 must be rejected before we accept the
     * genuine one, so that a passing positive check below cannot be masking
     * a verifyConfirm that accepts anything. Run against a disposable copy
     * of deviceCtx - mcuxClSpake2p_verifyConfirm wipes the context's
     * long-lived secrets (confirm keys, w0/w1, ephemeralScalar) whenever it
     * returns a terminal status, and MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED is
     * one such status (RFC9383/Matter/CCC all mandate aborting the protocol
     * on a confirmation mismatch), so reusing the live deviceCtx for the
     * genuine check below would spuriously fail once its confirm key is
     * gone. Expects CONFIRM_FAILED specifically, not OK, so this cannot use
     * MCUXCLSPAKE2P_FP_CALL_OR_RETURN (which only accepts a single success
     * status); checked manually instead. */
    {
        mcuxClSpake2p_Context_t scratchCtx = deviceCtx;
        uint8_t corruptM1[MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128];
        (void) memcpy(corruptM1, M1, sizeof(corruptM1));
        corruptM1[0] ^= 0x01u;
        mcuxClSpake2p_Status_t status = mcuxClSpake2p_verifyConfirm(pSession, &scratchCtx, corruptM1, confirmLen);
        if (MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED != status)
        {
            return MCUXCLEXAMPLE_STATUS_ERROR;
        }
    }

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_verifyConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_verifyConfirm(pSession, &deviceCtx, M1, confirmLen));

    /* M2: computed by the device (prover), verified by the vehicle
     * (verifier). Checked against the published value. */
    uint8_t M2[MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128];

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_generateConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_generateConfirm(pSession, &deviceCtx, M2, &confirmLen));
    if (MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128 != confirmLen
        || !mcuxClCore_assertEqual(M2, vec_M2, sizeof(vec_M2)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_verifyConfirm,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_verifyConfirm(pSession, &vehicleCtx, M2, confirmLen));

    /* Both sides must now agree on K = CK || SK, matching the published value. */
    uint8_t sharedDevice[MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC];
    uint8_t sharedVehicle[MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC];
    uint32_t sharedLen = MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC;

    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_getSharedKey,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_getSharedKey(pSession, &deviceCtx, sharedDevice, &sharedLen));
    if (MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC != sharedLen
        || !mcuxClCore_assertEqual(sharedDevice, vec_K, sizeof(vec_K)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }
    MCUXCLSPAKE2P_FP_CALL_OR_RETURN(
        mcuxClSpake2p_getSharedKey,
        MCUXCLSPAKE2P_STATUS_OK,
        MCUXCLEXAMPLE_STATUS_ERROR,
        mcuxClSpake2p_getSharedKey(pSession, &vehicleCtx, sharedVehicle, &sharedLen));
    if (MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC != sharedLen
        || !mcuxClCore_assertEqual(sharedVehicle, vec_K, sizeof(vec_K)))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    (void) mcuxClSpake2p_abort(pSession, &deviceCtx);
    (void) mcuxClSpake2p_abort(pSession, &vehicleCtx);

    return MCUXCLEXAMPLE_STATUS_OK;
}
