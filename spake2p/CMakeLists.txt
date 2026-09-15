#---------------------------------------------
# Copyright 2026 NXP.
# SPDX-License-Identifier: BSD-3-Clause
#---------------------------------------------

########################
#    Includes          #
########################
if (CONFIG_MCUX_COMPONENT_component.sgi_pkc_spake2p)
    mcux_add_include(
        INCLUDES includes
                 BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
    mcux_add_include(
        INCLUDES src/inc
                 BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
endif()

########################
#    Variants           #
########################

# All three variant sources are always built together, in shared translation
# units: mcuxClSpake2p_resolveVariant (mcuxClSpake2p_Utils.c) and the
# variant-specific transcript/key-schedule logic (mcuxClSpake2p_KeySchedule.c)
# are each guarded per-variant by #if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_*),
# so disabling a variant here compiles its logic out rather than relying on
# the linker to drop it.

# This component does not implement the SPAKE2+ registration phase (deriving
# w0/w1/L from a password): it accepts already-derived key material in a
# byte layout compatible with the PSA SPAKE2+ key export formats, see
# mcuxClSpake2p_classifyKeyBlob and the file header of
# mcuxClSpake2p_Constants.c.

if (CONFIG_MCUX_COMPONENT_component.sgi_pkc_spake2p)
    mcux_add_source(
        SOURCES src/mcuxClSpake2p_Constants.c
                src/mcuxClSpake2p_Protocol.c
                src/mcuxClSpake2p_KeySchedule.c
                src/mcuxClSpake2p_Utils.c

                includes/mcuxClSpake2p.h
                includes/mcuxClSpake2p_Types.h
                includes/mcuxClSpake2p_Functions.h

                src/inc/internal/mcuxClSpake2p_Internal.h
                BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
endif()

if (CONFIG_MCUX_COMPONENT_component.sgi_pkc_spake2p.matter)
    mcux_add_macro("-DMCUXCL_FEATURE_SPAKE2P_VARIANT_MATTER=1")
endif()

if (CONFIG_MCUX_COMPONENT_component.sgi_pkc_spake2p.ccc)
    mcux_add_macro("-DMCUXCL_FEATURE_SPAKE2P_VARIANT_CCC=1")
endif()

if (CONFIG_MCUX_COMPONENT_component.sgi_pkc_spake2p.rfc9383)
    mcux_add_macro("-DMCUXCL_FEATURE_SPAKE2P_VARIANT_RFC9383=1")
endif()

########################
#    Examples           #
########################

if (CONFIG_MCUX_COMPONENT_component.sgi_pkc_spake2p.examples_matter)
    mcux_add_source(
        SOURCES examples/mcuxClSpake2p_Matter_P256_example.c
                examples/mcuxClSpake2p_Draft02_P256_example.c
                BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
    mcux_add_include(
        INCLUDES examples
                 BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
endif()

if (CONFIG_MCUX_COMPONENT_component.sgi_pkc_spake2p.examples_ccc)
    mcux_add_source(
        SOURCES examples/mcuxClSpake2p_CCC_P256_example.c
                BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
    mcux_add_include(
        INCLUDES examples
                 BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
endif()

if (CONFIG_MCUX_COMPONENT_component.sgi_pkc_spake2p.examples_rfc9383)
    mcux_add_source(
        SOURCES examples/mcuxClSpake2p_Rfc9383_P256_example.c
                src/ex/mcuxClSpake2p_KeySchedule_test.c
                BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
    mcux_add_include(
        INCLUDES examples
                 BASE_PATH ${SdkRootDirPath}/components/sgi_pkc/spake2p/
    )
endif()
