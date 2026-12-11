/*
 * If not stated otherwise in this file or this component's Licenses.txt file the
 * following copyright and licenses apply:
 *
 * Copyright 2015 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/

/**********************************************************************
   Copyright [2014] [Cisco Systems, Inc.]
 
   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at
 
       http://www.apache.org/licenses/LICENSE-2.0
 
   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
**********************************************************************/


/**********************************************************************

    module:    bbhm_udpechoplus_interface.h

        For Broadband Home Manager Model Implementation (BBHM),
        BroadWay Service Delivery System

    ---------------------------------------------------------------

    description:

        This wrapper file defines all the platform-independent
        functions and macros for the UDP ECHO Server Object.

    ---------------------------------------------------------------

    environment:

        platform independent

    ---------------------------------------------------------------

    author:

        Bin Zhu

    ---------------------------------------------------------------

    revision:

        06/22/2010    initial revision.

**********************************************************************/


#ifndef  _BBHM_UDPECHOPLUS_INTERFACE_
#define  _BBHM_UDPECHOPLUS_INTERFACE_


/*
 * This object is derived a virtual base object defined by the underlying framework. We include the
 * interface header files of the base object here to shield other objects from knowing the derived
 * relationship between this object and its base class.
 */
#include "ansc_co_interface.h"
#include "ansc_co_external_api.h"
/*#include "bbhm_properties.h"*/
#include "bbhm_diageo_interface.h"
#include "dslh_definitions_tr143.h"


/*******************************************************************
       BBHM UDP ECHO PLUS CLIENT COMPONENT OBJECT DEFINITION
********************************************************************/
#define  BBHM_UDPECHOPLUS_L1_NAME                         "UDPEchoPlus"
#if 0
#define  BBHM_UDPECHOPLUS_RR_NAME_Interface               "Interface"
#define  BBHM_UDPECHOPLUS_RR_NAME_Enable                  "Enable"
#define  BBHM_UDPECHOPLUS_RR_NAME_SourceIPAddress         "SourceIPAddress"
#define  BBHM_UDPECHOPLUS_RR_NAME_UDPPort                 "UDPPort"
#define  BBHM_UDPECHOPLUS_RR_NAME_EchoPlusEnabled         "EchoPlusEnabled"
#endif
/***********************************************************
      TR143 UDP ECHO PLUS CLIENT STATS STRUCTURE
***********************************************************/
typedef  struct
_DSLH_TR143_UDPECHOPLUS_ENTRY
{
    SINGLE_LINK_ENTRY               Linkage;
    BOOLEAN                         PacketSuccess;
    BOOL                            SendFailed;
    ANSC_UNIVERSAL_TIME             PacketSendTime;
    ANSC_UNIVERSAL_TIME             PacketReceiveTime;
    ULONG                           TestGenSN;
    ULONG                           TestRespSN;
    ULONG                           TestRespRcvTimeStamp;
    ULONG                           TestRespReplyTimeStamp;
    ULONG                           TestRespReplyFailureCount;
    ULONG                           PacketSuccessCount;
}
DSLH_TR143_UDPECHOPLUS_ENTRY,  *PDSLH_TR143_UDPECHOPLUS_ENTRY;
#define  ACCESS_DSLH_TR143_UDPECHOPLUS_ENTRY(p)             \
         ACCESS_CONTAINER(p, DSLH_TR143_UDPECHOPLUS_ENTRY, Linkage)


typedef struct
_DSLH_UDP_ECHO_PLUS_STATS
{
        ULONG                   DiagStates;
        ULONG                   RoundTripPacketLoss;
        ULONG                   SentPacketLoss;
        ULONG                   ReceivePacketLoss;
        ULONG                   RoundTripDelay;
        ULONG                   OneWayIPPacketDelayVariation;
        ANSC_UNIVERSAL_TIME     TestStartTime;
        ANSC_UNIVERSAL_TIME     TestEndTime;
        ULONG                   SuccessCount;
        ULONG                   FailureCount;
        ULONG                   AverageResponseTime;
        ULONG                   MinimumResponseTime;
        ULONG                   MaximumResponseTime;
        ULONG                   IndividualPacketResultNumberOfEntries;
        ULONG                   UDPEchoDiagnosticsMaxResults;	
	ANSC_HANDLE             hDiaginfo;
	ULONG                   UpdatedAt;
}
DSLH_UDP_ECHO_PLUS_STATS, *PDSLH_UDP_ECHO_PLUS_STATS;

#define DslhCleanUdpEchoPlusIno(d_info)                                                \
    {                                                                                  \
        if (d_info->hDiaginfo != NULL) {                                               \
            AnscFreeMemory(d_info->hDiaginfo);                                         \
        }                                                                              \
    }

#define DslhResetUDPEchoPlusStats(d_info)                        	                \
        {                                                               	        \
            DslhCleanUdpEchoPlusIno(d_info);                                            \
	    AnscZeroMemory(d_info, sizeof(DSLH_UDP_ECHO_PLUS_STATS));           	\
   	    d_info->RoundTripPacketLoss                 	= 0;                	\
            d_info->SentPacketLoss                      	= 0;                    \
            d_info->ReceivePacketLoss                   	= 0;                    \
            d_info->RoundTripDelay                      	= 0;                    \
            d_info->OneWayIPPacketDelayVariation        	= 0;                    \
            d_info->SuccessCount                        	= 0;                    \
            d_info->FailureCount                        	= 0;                    \
            d_info->AverageResponseTime                 	= 0;                    \
            d_info->MinimumResponseTime                 	= 0;                    \
            d_info->MaximumResponseTime                 	= 0;                    \
            d_info->IndividualPacketResultNumberOfEntries 	= 0;                  	\
            d_info->UDPEchoDiagnosticsMaxResults        	= 255;                  \
	    d_info->hDiaginfo                                   = NULL;                 \
	    d_info->UpdatedAt                                   = 0;                    \
        }                                                                     
/*
 * Since we write all kernel modules in C (due to better performance and lack of compiler support),
 * we have to simulate the C++ object by encapsulating a set of functions inside a data structure.
 */

typedef  ANSC_HANDLE
(*PFN_BBHMUDPECHOPLUS_GET_INFO)
    (
        ANSC_HANDLE                 hThisObject
    );

typedef  ANSC_STATUS
(*PFN_BBHMUDPECHOPLUS_ACTION)
    (
        ANSC_HANDLE                 hThisObject
    );

typedef  ANSC_STATUS
(*PFN_BBHMUDPECHOPLUS_ADD_ENTRY)
    (
        ANSC_HANDLE                 hThisObject,
        ULONG test_gen_sn,
        ULONG test_resp_sn,
        ULONG test_resp_recv_timestamp,
        ULONG test_resp_reply_timestamp,
        ULONG test_resp_failure_count,
        BOOLEAN     test_resp_packet_success,
	BOOL        send_failed,
        ANSC_UNIVERSAL_TIME PacketSendTime,
        ANSC_UNIVERSAL_TIME PacketReceiveTime
    );

typedef  ANSC_STATUS
(*PFN_BBHMUDPECHOPLUS_CALCULATE_RESULT)
    (
        ANSC_HANDLE                 hThisObject,
        ULONG                       Num
    );

#define  BBHM_UDP_ECHOPLUS_CLASS_CONTENT                          \
    /* duplication of the base object class content */            \
    BBHM_DIAG_EXEC_CLASS_CONTENT                                  \
    /* start of object class content */                           \
    BOOL                                bIsUdpEchoPlusDiagOn;     \
    BOOL                                bStopUdpEchoPlusDiag;     \
    BOOL                                bUdpEchoPlusNotifyNeeded; \
    DSLH_TR143_UDP_ECHO_PLUS_INFO       UDPEchoPlusInfo;          \
    DSLH_UDP_ECHO_PLUS_STATS            UDPEchoPlusStats;         \
    PFN_BBHMUDPECHOPLUS_GET_INFO        GetConfig;                \
    PFN_BBHMUDPECHOPLUS_ADD_ENTRY       AddEchoPlusEntry;         \
    PFN_BBHMUDPECHOPLUS_ACTION          PopEchoPlusEntry;         \
    SLIST_HEADER                        EchoTable;                \
    ANSC_LOCK                           EchoTableLock;            \
    PFN_BBHMUDPECHOPLUS_CALCULATE_RESULT CalculateEchoPlusResult; \
    /* end of object class content */                                  

typedef  struct
_BBHM_UDP_ECHOPLUS_OBJECT
{
    BBHM_UDP_ECHOPLUS_CLASS_CONTENT
}
BBHM_UDP_ECHOPLUS_OBJECT,  *PBBHM_UDP_ECHOPLUS_OBJECT;

#define  ACCESS_BBHM_UDP_ECHOPLUS_OBJECT(p)       \
         ACCESS_CONTAINER(p, BBHM_UDP_ECHOPLUS_OBJECT, Linkage)


#endif
