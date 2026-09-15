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
#include <stdint.h>

#include <mcuxClCore_Platform.h>
#include <mcuxCsslFlowProtection.h>

#include <mcuxClSpake2p.h>
#include <internal/mcuxClSpake2p_Internal.h>
#include "mcuxClSpake2p_Types.h"


/**********************************************************/
/* Key blob classification                                */
/**********************************************************/

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_classifyKeyBlob)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_classifyKeyBlob(
    mcuxClSpake2p_Role_t role,
    uint32_t keyBlobLen,
    mcuxClSpake2p_BlobKind_t *pKind
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_classifyKeyBlob);

    if (pKind == NULL)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_classifyKeyBlob, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    mcuxClSpake2p_Status_t result = MCUXCLSPAKE2P_STATUS_INVALID_PARAMS;

    switch (role)
    {
        case MCUXCLSPAKE2P_ROLE_PROVER:
            /* [MATTER] section 3.10: "w1 SHALL NOT be stored in the Responder" ->
             * the prover is the only role allowed to hold w1, so only the
             * (w0 || w1) layout, i.e. the PSA_KEY_TYPE_SPAKE2P_KEY_PAIR export
             * format, is accepted here. */
            if (MCUXCLSPAKE2P_BLOB_IS_PROVER(keyBlobLen))
            {
                *pKind = MCUXCLSPAKE2P_BLOB_KIND_PROVER_W0W1;
                result = MCUXCLSPAKE2P_STATUS_OK;
            }
            break;

        case MCUXCLSPAKE2P_ROLE_VERIFIER:
            if (MCUXCLSPAKE2P_BLOB_IS_VERIFIER(keyBlobLen))
            {
                /* (w0 || L): the recommended, provisioned verifier form,
                 * matching the PSA_KEY_TYPE_SPAKE2P_PUBLIC_KEY export format. */
                *pKind = MCUXCLSPAKE2P_BLOB_KIND_VERIFIER_W0L;
                result = MCUXCLSPAKE2P_STATUS_OK;
            }
            break;

        default:
            break;
    }

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_classifyKeyBlob, result);
}


/**********************************************************/
/* Variant resolution                                     */
/**********************************************************/


MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_resolveVariant)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_resolveVariant(
    mcuxClSpake2p_Variant_t variant,
    mcuxClSpake2p_Schedule_t *pSchedule,
    mcuxClSpake2p_MacKind_t *pMac
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_resolveVariant);
    mcuxClSpake2p_Status_t ret = MCUXCLSPAKE2P_STATUS_OK;
    switch (variant)
    {
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_MATTER)
        case MCUXCLSPAKE2P_VARIANT_MATTER:
            *pSchedule = MCUXCLSPAKE2P_SCHEDULE_MATTER;
            *pMac      = MCUXCLSPAKE2P_MAC_HMAC_SHA256;
            break;
#endif
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_CCC)
        case MCUXCLSPAKE2P_VARIANT_CCC:
            *pSchedule = MCUXCLSPAKE2P_SCHEDULE_CCC;
            *pMac      = MCUXCLSPAKE2P_MAC_CMAC_AES128;
            break;
#endif
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_RFC9383)
        case MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256:
            *pSchedule = MCUXCLSPAKE2P_SCHEDULE_RFC9383;
            *pMac      = MCUXCLSPAKE2P_MAC_HMAC_SHA256;
            break;
        case MCUXCLSPAKE2P_VARIANT_RFC9383_CMAC_AES128:
            *pSchedule = MCUXCLSPAKE2P_SCHEDULE_RFC9383;
            *pMac      = MCUXCLSPAKE2P_MAC_CMAC_AES128;
            break;
#endif
        default:
            ret = MCUXCLSPAKE2P_STATUS_NOT_SUPPORTED;
            break;
    }
    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_resolveVariant, ret);
}
