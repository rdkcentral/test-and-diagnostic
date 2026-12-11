/*
 * If not stated otherwise in this file or this component's Licenses.txt file the
 * following copyright and licenses apply:
 *
 * Copyright 2022 Deutsche Telekom AG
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

    module:	bbhm_udpechoplus_action.c

        For Broadband Home Manager Model Implementation (BBHM),
        BroadWay Service Delivery System

    ---------------------------------------------------------------

    description:

        This module implements the advanced policy-access functions
        of the Bbhm UDP Echo Plus Client Object
        *   dslhUdpEchoPlusGetDiagInterfaceIPAddress
        *   dslhUdpEchoPlusGetDiagInterface
        *   bbhmUdpEchoPlusStartUdpEchoTask
        *   BbhmUdpEchoPlusStartDiag
        *   BbhmUdpEchoPlusStopDiag
        *   BbhmUdpEchoPlusGetResult
        *   BbhmUdpEchoPlusRetrieveResult
        *   BbhmUdpEchoPlusGetConfig
        *   BbhmUdpEchoPlusSetConfig

    ---------------------------------------------------------------

    environment:

        platform independent

    ---------------------------------------------------------------

    author:

    	Sruthi A S

    ---------------------------------------------------------------

    revision:

        02/14/2024    initial revision.

**********************************************************************/


#include "bbhm_udpechoplus_global.h"
#include "ansc_xsocket_external_api.h"
#include "safec_lib_common.h"

#include <errno.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <limits.h>

#define BUF_SIZE 256

#define UEP_OFF_TESTGEN_SN              0U
#define UEP_OFF_TESTRESP_SN             4U
#define UEP_OFF_TESTRESP_RECV_TS        8U
#define UEP_OFF_TESTRESP_REPLY_TS       12U
#define UEP_OFF_TESTRESP_FAIL_CNT       16U
#define UEP_OFF_TEST_ITERATION          20U

#define UDP_ECHO_PLUS_PAYLOAD_MIN       24U
#define UDP_ECHO_PLUS_PAYLOAD_LEGACY    20U

static void
uep_put_be32(unsigned char *dst, uint32_t hostval)
{
    uint32_t net = htonl(hostval);

    memcpy(dst, &net, sizeof(net));
}

static uint32_t
uep_get_be32(const unsigned char *src)
{
    uint32_t net = 0;

    memcpy(&net, src, sizeof(net));
    return ntohl(net);
}

static int
uep_resolve_host(const char *host, const char *port, const char *protocolVersion, struct addrinfo **res_out)
{
    struct addrinfo hints;

    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    if (protocolVersion != NULL && strcasecmp(protocolVersion, "IPv4") == 0)
    {
        hints.ai_family = AF_INET;
        return getaddrinfo(host, port, &hints, res_out);
    }
    if (protocolVersion != NULL && strcasecmp(protocolVersion, "IPv6") == 0)
    {
        hints.ai_family = AF_INET6;
        return getaddrinfo(host, port, &hints, res_out);
    }

    /* Any / empty / unknown: prefer IPv6 then IPv4 */
    hints.ai_family = AF_INET6;
    if (getaddrinfo(host, port, &hints, res_out) == 0)
    {
        return 0;
    }
    hints.ai_family = AF_INET;
    return getaddrinfo(host, port, &hints, res_out);
}

static int
uep_bind_local_socket(int sockfd, int family, const char *ip_used, USHORT usPort)
{
    struct sockaddr_storage ss;
    int                     rc = -1;

    memset(&ss, 0, sizeof(ss));

    if (family == AF_INET6)
    {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;

        a6->sin6_family = AF_INET6;
        a6->sin6_port   = htons(usPort);
        rc = inet_pton(AF_INET6, ip_used, &a6->sin6_addr);
        if (rc != 1)
        {
            return -1;
        }
        return bind(sockfd, (struct sockaddr *)a6, sizeof(*a6));
    }

    {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;

        a4->sin_family = AF_INET;
        a4->sin_port   = htons(usPort);
        rc = inet_pton(AF_INET, ip_used, &a4->sin_addr);
        if (rc != 1)
        {
            return -1;
        }
        return bind(sockfd, (struct sockaddr *)a4, sizeof(*a4));
    }
}

static void
uep_set_so_timeout_ms(int sockfd, ULONG timeout_ms)
{
    struct timeval tv;

    if (timeout_ms < 1UL)
    {
        timeout_ms = 1UL;
    }
    tv.tv_sec  = (time_t)(timeout_ms / 1000UL);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000UL) * 1000UL);
    (void)setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    (void)setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
}

/* Elapsed milliseconds since start; 0 on gettimeofday failure. */
static ULONG
uep_elapsed_ms(const struct timeval *start)
{
    struct timeval now;

    if (gettimeofday(&now, NULL) != 0)
    {
        return 0;
    }
    if (now.tv_sec < start->tv_sec)
    {
        return 0;
    }
    return (ULONG)((now.tv_sec - start->tv_sec) * 1000L
                   + (now.tv_usec - start->tv_usec) / 1000L);
}

static void
uep_apply_dscp(int sockfd, int family, ULONG dscp)
{
    int tos;

    if (dscp > 63UL)
    {
        return;
    }
    tos = (int)(dscp << 2);

    if (family == AF_INET)
    {
        (void)setsockopt(sockfd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
    }
    else if (family == AF_INET6)
    {
        (void)setsockopt(sockfd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos));
    }
}

pthread_cond_t  UdpEchoPlusDiagCond             =       PTHREAD_COND_INITIALIZER;
pthread_mutex_t UdpEchoPlusDiagMutex            =       PTHREAD_MUTEX_INITIALIZER;

/*
 * Convert PacketSend/ReceiveTime to absolute µs for RTT / IPDV deltas.
 *
 * TR-143 / Device:2 UDPEchoDiagnostics: ResponseTime is in microseconds;
 * Avg/Min/Max are over successful responses only (PacketSuccess).
 *
 * Must include calendar fields above Second: previously Second+MicroSecond
 * alone made Recv-Send underflow when a reply crossed :59 → :00.
 */
static int64_t
convertTimestamp(USER_SYSTEM_TIME timestamp)
{
    int64_t total_sec;

    total_sec = ((int64_t)timestamp.DayOfMonth * 86400LL)
                + ((int64_t)timestamp.Hour * 3600LL)
                + ((int64_t)timestamp.Minute * 60LL)
                + (int64_t)timestamp.Second;

    return (total_sec * 1000000LL) + (int64_t)timestamp.MicroSecond;
}

/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusAddEchoEntry
            (
                ANSC_HANDLE hThisObject,
                ULONG test_gen_sn,
                ULONG test_resp_sn,
                ULONG test_resp_recv_timestamp,
                ULONG test_resp_reply_timestamp,
                ULONG test_resp_failure_count,
                BOOLEAN test_resp_packet_success,
                BOOL send_failed,
                ANSC_UNIVERSAL_TIME PacketSendTime,
                ANSC_UNIVERSAL_TIME PacketReceiveTime
            );

    description:

        This function is called to set  Echo Entry information.

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

                ULONG                       Dstip
                The destination of the packets.

                USHORT                      Index
                Index of packets sent

                ULONG                       StartTime
                Time to start the query.

    return:     status of operation.

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusAddEchoEntry
   (ANSC_HANDLE hThisObject ,
    ULONG test_gen_sn,
    ULONG test_resp_sn,
    ULONG test_resp_recv_timestamp,
    ULONG test_resp_reply_timestamp,
    ULONG test_resp_failure_count,
    BOOLEAN     test_resp_packet_success,
    BOOL        send_failed,
    ANSC_UNIVERSAL_TIME PacketSendTime,
    ANSC_UNIVERSAL_TIME PacketReceiveTime
)
{
    ANSC_STATUS                     returnStatus = ANSC_STATUS_SUCCESS;
    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject    = (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;
    PDSLH_TR143_UDPECHOPLUS_ENTRY   pEchoEntry   = NULL;

    pEchoEntry = (PDSLH_TR143_UDPECHOPLUS_ENTRY)AnscAllocateMemory(sizeof(DSLH_TR143_UDPECHOPLUS_ENTRY));

    if ( !pEchoEntry )
    {
        return  ANSC_STATUS_RESOURCES;
    }

    pEchoEntry->PacketSuccess              = test_resp_packet_success;
    pEchoEntry->SendFailed                 = send_failed;
    pEchoEntry->PacketSendTime             = PacketSendTime;
    pEchoEntry->PacketReceiveTime          = PacketReceiveTime;
    pEchoEntry->TestGenSN                  = test_gen_sn;
    pEchoEntry->TestRespSN                 = test_resp_sn;
    pEchoEntry->TestRespRcvTimeStamp       = test_resp_recv_timestamp;
    pEchoEntry->TestRespReplyTimeStamp     = test_resp_reply_timestamp;
    pEchoEntry->TestRespReplyFailureCount  = test_resp_failure_count;
    
    AnscAcquireLock(&pMyObject->EchoTableLock);
    AnscSListPushEntry(&pMyObject->EchoTable, &pEchoEntry->Linkage);
    AnscReleaseLock(&pMyObject->EchoTableLock);

    return  returnStatus;
}

/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusPopEchoEntry
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to close this object.

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     status of operation.

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusPopEchoEntry
    (
        ANSC_HANDLE                 hThisObject
    )
{
    ANSC_STATUS                     returnStatus = ANSC_STATUS_SUCCESS;
    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject           = (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;
    PDSLH_TR143_UDPECHOPLUS_ENTRY   pEchoEntry          = NULL;
    PSINGLE_LINK_ENTRY              pSLinkEntry         = NULL;

    AnscAcquireLock(&pMyObject->EchoTableLock);
    pSLinkEntry = AnscSListPopEntry(&pMyObject->EchoTable);

    while ( pSLinkEntry )
    {

        pEchoEntry                               = ACCESS_DSLH_TR143_UDPECHOPLUS_ENTRY(pSLinkEntry);
        pSLinkEntry                              = AnscSListPopEntry(&pMyObject->EchoTable);

        AnscFreeMemory(pEchoEntry);
        pEchoEntry = NULL;
    }
    AnscReleaseLock(&pMyObject->EchoTableLock);

    return returnStatus;
}

/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusCalculateResult
            (
                ANSC_HANDLE                 hThisObject,
                ULONG                       Num
            );

    description:

        This function is called to calculate diag result.

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

                ULONG                       Num
                Number of diag result.

    return:     status of operation.

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusCalculateResult
    (
        ANSC_HANDLE                 hThisObject,
        ULONG                       Num
    )
{
    ANSC_STATUS                     returnStatus        = ANSC_STATUS_SUCCESS;
    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject           = (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;
    PDSLH_UDP_ECHO_PLUS_STATS       pUdpEchoPlusStats   = (PDSLH_UDP_ECHO_PLUS_STATS)&pMyObject->UDPEchoPlusStats;
    PSINGLE_LINK_ENTRY              pSLinkEntry         = NULL;
    PDSLH_TR143_UDPECHOPLUS_ENTRY   pEchoEntry          = NULL;
    PDSLH_TR143_UDPECHOPLUS_ENTRY   pDiagnsInfo         = (PDSLH_TR143_UDPECHOPLUS_ENTRY)pUdpEchoPlusStats->hDiaginfo;
    ULONG                           i                   = 0;

    /* DM exposes these as uint (unsigned 32-bit); struct stores them as ULONG. */
    unsigned int SuccessCount = 0;
    unsigned int FailureCount = 0;
    unsigned int AverageResponseTime = 0;
    unsigned int MinimumResponseTime = UINT_MAX;
    unsigned int MaximumResponseTime = 0;
    unsigned int RoundTripDelay = 0;
    uint64_t     AverageResponseTimeSum = 0;
    uint64_t     RoundTripDelaySum = 0;
    unsigned int RoundTripPacketLoss =0;
    unsigned int SentPacketLoss =0;
    unsigned int ReceivePacketLoss =0;
    unsigned int OneWayIPPacketDelayVariation =0;
    unsigned int NoOfSentPackets =0;
    unsigned int SendFailCount =0;
    int64_t                         SendTimeDelta       = 0;
    int64_t                         GsPrevious          = 0;
    /* TR-143 A.1.8.3: Rr = TestRespRecvTimeStamp, Rs = TestRespReplyTimeStamp (32-bit server µs clock) */
    int64_t                         RrTimeDeltaSum      = 0;
    uint32_t                        RrPrevious_u        = 0;
    int                             have_Rr_prev        = 0;
    int64_t                         RsTimeDeltaSum      = 0;
    uint32_t                        RsPrevious_u        = 0;
    int                             have_Rs_prev        = 0;
    int64_t                         PacketReceiveTimeDelta = 0;
    int64_t                         GrPrevious          = 0;
    int64_t                         SendTime            = 0;
    int64_t                         ReciveTime          = 0;
    int64_t                         PacketSendTime      = 0;
    int64_t                         PacketReceiveTime   = 0;
    unsigned int                    has_server_ts       = 0;


    if ( pDiagnsInfo )
    {
        AnscFreeMemory(pDiagnsInfo);
        pDiagnsInfo = NULL;
    }


    pDiagnsInfo = (PDSLH_TR143_UDPECHOPLUS_ENTRY)AnscAllocateMemory(sizeof(DSLH_TR143_UDPECHOPLUS_ENTRY) * Num);

    if ( !pDiagnsInfo )
    {
        return ANSC_STATUS_RESOURCES;
    }
    else
    {
        pUdpEchoPlusStats->hDiaginfo = pDiagnsInfo;
    }


    AnscAcquireLock(&pMyObject->EchoTableLock);
    pSLinkEntry = AnscSListPopEntry(&pMyObject->EchoTable);

    i = Num-1;

    while ( pSLinkEntry )
    {
        pEchoEntry                               = ACCESS_DSLH_TR143_UDPECHOPLUS_ENTRY(pSLinkEntry);
        pSLinkEntry                              = AnscSListPopEntry(&pMyObject->EchoTable);


        pDiagnsInfo[i].PacketSuccess             = pEchoEntry->PacketSuccess;
        pDiagnsInfo[i].SendFailed                = pEchoEntry->SendFailed;
        pDiagnsInfo[i].PacketSendTime            = pEchoEntry->PacketSendTime;
        pDiagnsInfo[i].PacketReceiveTime         = pEchoEntry->PacketReceiveTime;
        pDiagnsInfo[i].TestGenSN                 = pEchoEntry->TestGenSN;
        pDiagnsInfo[i].TestRespSN                = pEchoEntry->TestRespSN ;
        pDiagnsInfo[i].TestRespRcvTimeStamp      = pEchoEntry->TestRespRcvTimeStamp;
        pDiagnsInfo[i].TestRespReplyTimeStamp    = pEchoEntry->TestRespReplyTimeStamp;
        pDiagnsInfo[i].TestRespReplyFailureCount = pEchoEntry->TestRespReplyFailureCount;
        
	i--;
        AnscFreeMemory(pEchoEntry);
        pEchoEntry = NULL;


    }

    AnscReleaseLock(&pMyObject->EchoTableLock);

    /* TR-143 A.1.8.3 one-way IPDV needs TestRespRecvTimeStamp / TestRespReplyTimeStamp; plain echo has none. */
    {
        unsigned int s;

        for (s = 0; s < Num; s++)
        {
            if (pDiagnsInfo[s].PacketSuccess
                && (pDiagnsInfo[s].TestRespRcvTimeStamp != 0
                    || pDiagnsInfo[s].TestRespReplyTimeStamp != 0))
            {
                break;
            }
        }
        has_server_ts = (s < Num) ? 1 : 0;
    }

    /* Calulations Of UdpEchoPlus Results */
    for (unsigned int j = 0; j < Num; j++) {

         if (pDiagnsInfo[j].PacketSuccess == TRUE) {
            int64_t      response_time_us;
            unsigned int rtt_us;

            PacketSendTime = convertTimestamp(pDiagnsInfo[j].PacketSendTime);
            PacketReceiveTime = convertTimestamp(pDiagnsInfo[j].PacketReceiveTime);
            response_time_us = PacketReceiveTime - PacketSendTime;
            if (response_time_us < 0)
            {
                CcspTraceWarning(("%s: negative RTT (send=%lld recv=%lld GenSN=%lu); clamp to 0\n",
                                  __FUNCTION__,
                                  (long long)PacketSendTime,
                                  (long long)PacketReceiveTime,
                                  (ULONG)pDiagnsInfo[j].TestGenSN));
                rtt_us = 0;
            }
            else if (response_time_us > (int64_t)UINT_MAX)
            {
                rtt_us = UINT_MAX;
            }
            else
            {
                rtt_us = (unsigned int)response_time_us;
            }

            if (pDiagnsInfo[j].TestRespRcvTimeStamp != 0
                || pDiagnsInfo[j].TestRespReplyTimeStamp != 0)
            {
                /* Server processing delay (Reply - Recv); uint32 modular subtract. */
                RoundTripDelaySum += (uint32_t)(pDiagnsInfo[j].TestRespReplyTimeStamp
                    - pDiagnsInfo[j].TestRespRcvTimeStamp);
            }
            else
            {
                /* Plain echo: no server µs timestamps — approximate with measured RTT (µs). */
                RoundTripDelaySum += rtt_us;
            }

            (SuccessCount)++;
            AverageResponseTimeSum += rtt_us;

            if (rtt_us < MinimumResponseTime) {
                MinimumResponseTime = rtt_us;
            }
            if (rtt_us > MaximumResponseTime) {
                MaximumResponseTime = rtt_us;
            }
	    if (GsPrevious != 0) {
                SendTime = PacketSendTime - GsPrevious;
                SendTimeDelta += SendTime;
            }
            GsPrevious = PacketSendTime;

            if (has_server_ts)
            {
                uint32_t rr = (uint32_t)pDiagnsInfo[j].TestRespRcvTimeStamp;
                uint32_t rs = (uint32_t)pDiagnsInfo[j].TestRespReplyTimeStamp;

                if (have_Rr_prev) {
                    RrTimeDeltaSum += (int64_t)(uint32_t)(rr - RrPrevious_u);
                }
                RrPrevious_u = rr;
                have_Rr_prev = 1;

                if (have_Rs_prev) {
                    RsTimeDeltaSum += (int64_t)(uint32_t)(rs - RsPrevious_u);
                }
                RsPrevious_u = rs;
                have_Rs_prev = 1;

                if (GrPrevious != 0) {
                    ReciveTime = PacketReceiveTime - GrPrevious;
                    PacketReceiveTimeDelta += ReciveTime;
                }
                GrPrevious = PacketReceiveTime;
            }
        }
	else 
	{
            (FailureCount)++;
        }
    }

    for (unsigned int j = 0; j < Num; j++) {
        if (pDiagnsInfo[j].SendFailed) {
            SendFailCount++;
        }
    }

     /* TR-143 DM: Avg/Min/Max over successful responses only; MUST be 0 if none. */
    if (SuccessCount > 0) {
        AverageResponseTime = (unsigned int)(AverageResponseTimeSum / SuccessCount);
        RoundTripDelay = (unsigned int)(RoundTripDelaySum / SuccessCount);
    }
    else
    {
        MinimumResponseTime = 0;
        MaximumResponseTime = 0;
        AverageResponseTime = 0;
        RoundTripDelay = 0;
    }

    NoOfSentPackets = Num;
    RoundTripPacketLoss = (NoOfSentPackets-SuccessCount);
    /* Telekom: SendFailed marks sendto() failures; rest of failures are treated as receive-side loss. */
    SentPacketLoss = SendFailCount;
    ReceivePacketLoss = FailureCount - SendFailCount;
    if (has_server_ts)
    {
        /*
         * A.1.8.3 TR143 specification:
         *   sent path  sum = sum(Gs_i-Gs_prv) - sum(Rr_i-Rr_prv) = (Gs_last-Gs_first)-(Rr_last-Rr_first)
         *   recv path  sum = sum(Rs_i-Rs_prv) - sum(Gr_i-Gr_prv) = (Rs_last-Rs_first)-(Gr_last-Gr_first)
         * Use int64_t so (SendTimeDelta - Rr...) never unsigned-wraps when clocks differ slightly.
         */
        int64_t sentPath = SendTimeDelta - RrTimeDeltaSum;
        int64_t recvPath = RsTimeDeltaSum - PacketReceiveTimeDelta;
        int64_t combined = (sentPath + recvPath) / 2;

        if (combined < 0) {
            combined = -combined;
        }
        if (combined > (int64_t)UINT_MAX) {
            combined = (int64_t)UINT_MAX;
        }
        OneWayIPPacketDelayVariation = (unsigned int)combined;
    }
    else
    {
        OneWayIPPacketDelayVariation = 0;
    }

    /* Assigning to results with corresponding struct */
    pUdpEchoPlusStats->SuccessCount = SuccessCount;
    pUdpEchoPlusStats->FailureCount = FailureCount;
    pUdpEchoPlusStats->MinimumResponseTime = MinimumResponseTime;
    pUdpEchoPlusStats->MaximumResponseTime = MaximumResponseTime;
    pUdpEchoPlusStats->AverageResponseTime = AverageResponseTime;
    pUdpEchoPlusStats->RoundTripDelay = RoundTripDelay;
    pUdpEchoPlusStats->OneWayIPPacketDelayVariation = OneWayIPPacketDelayVariation;
    pUdpEchoPlusStats->RoundTripPacketLoss = RoundTripPacketLoss;
    pUdpEchoPlusStats->SentPacketLoss = SentPacketLoss;
    pUdpEchoPlusStats->ReceivePacketLoss = ReceivePacketLoss;
    
    return  returnStatus;
}



/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        bbhmUdpEchoPlusStartUdpEchoTask
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to start UDP Echo Plus Client

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     status of operation.

**********************************************************************/
ANSC_STATUS
bbhmUdpEchoPlusStartUdpEchoTask
    (
        ANSC_HANDLE                 hThisObject
    )
{
    ANSC_STATUS                     returnStatus        = ANSC_STATUS_SUCCESS;
    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject           = (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;
    PDSLH_TR143_UDP_ECHO_PLUS_INFO  pUdpEchoPlusInfo    = (PDSLH_TR143_UDP_ECHO_PLUS_INFO)&pMyObject->UDPEchoPlusInfo;
    PDSLH_UDP_ECHO_PLUS_STATS       pUdpEchoPlusStats   = (PDSLH_UDP_ECHO_PLUS_STATS)&pMyObject->UDPEchoPlusStats;

    struct addrinfo                *res                 = NULL;
    int                             sockfd              = -1;
    char                            port[6]             = {0};
    USHORT                          usPort              = 0;
    ULONG                           MaxRetrieve         = 0;
    char                            send_buffer[BUF_SIZE];
    char                            rec_buffer[BUF_SIZE];
    uint32_t                        test_gen_sn         = 0;
    uint32_t                        test_resp_sn       = 0;
    uint32_t                        test_resp_recv_ts   = 0;
    uint32_t                        test_resp_reply_ts  = 0;
    uint32_t                        server_fail_cnt     = 0;
    uint32_t                        sent_test_gen_sn    = 0;
    BOOLEAN                         test_resp_packet_success = FALSE;
    ANSC_UNIVERSAL_TIME             PacketSendTime      = {0};
    ANSC_UNIVERSAL_TIME             PacketReceiveTime   = {0};
    ULONG                           send_len            = UDP_ECHO_PLUS_PAYLOAD_MIN;
    ULONG                           timeout_ms          = 0;

    char                            PrevDiagState[DEF_SIZE]     = {0};
    char                            CurrDiagState[DEF_SIZE]   = {0};
    char                            bufferState[DEF_SIZE_128]  = {0};
    int                             num_packets                = 0;
    int                             i                          = 0;
    struct sockaddr_storage         peer_addr;
    socklen_t                       peer_len;

    CcspTraceInfo(("UDP Echo Plus Diagnostics Started...!\n"));

    if ( !pMyObject->bActive )
    {
        return  ANSC_STATUS_FAILURE;
    }

    pMyObject->bUdpEchoPlusNotifyNeeded   = FALSE;

    /* init socket wrapper */
    AnscStartupXsocketWrapper((ANSC_HANDLE)pMyObject);

    /* reset the stats */
    DslhResetUDPEchoPlusStats((pUdpEchoPlusStats));

    /* turn on indicator to identify it test is started or not, if not already set */
    if (!pMyObject->bIsUdpEchoPlusDiagOn)
    {
        pMyObject->bIsUdpEchoPlusDiagOn         = TRUE;
    }

    num_packets = pUdpEchoPlusInfo->NumberOfRepetitions;
    CcspTraceInfo(("Number of Packets =%d\n", num_packets));

    /* Sending notification to webpa */
    getDiagnosticState(DSLH_DIAGNOSTIC_TYPE_UdpEchoPlus, PrevDiagState);
    pUdpEchoPlusStats->DiagStates = DSLH_TR143_DIAGNOSTIC_Requested;

    getDiagnosticState(DSLH_DIAGNOSTIC_TYPE_UdpEchoPlus, CurrDiagState);
    snprintf(bufferState, sizeof(bufferState), "%d,%s,%s,ccsp_string", CCSP_COMPONENT_ID_NOTIFY_COMP, CurrDiagState, PrevDiagState);

    Notify_change("Device.IP.Diagnostics.UDPEchoDiagnostics.DiagnosticsState", bufferState);
    getDiagnosticState(DSLH_DIAGNOSTIC_TYPE_UdpEchoPlus, PrevDiagState);

    if (pMyObject->bStopUdpEchoPlusDiag)
    {
        CcspTraceError(("Diagnostics Terminated\n"));
        returnStatus = ANSC_STATUS_FAILURE;
        goto EXIT;
    }

    if (!(pUdpEchoPlusInfo->Port))
    {
        CcspTraceError(("Port not set\n"));
        returnStatus = ANSC_STATUS_FAILURE;
        goto EXIT;
    }

    usPort = pUdpEchoPlusInfo->Port;
    {
        errno_t rc = sprintf_s(port, sizeof(port), "%d", usPort);
        if (rc < EOK)
        {
            ERR_CHK(rc);
        }
    }

    CcspTraceInfo(("!!! Host Port: %s !!!\n", port));
    CcspTraceInfo(("!!! Host Name: %s !!!\n", pUdpEchoPlusInfo->Host));

    /* TR-143: Timeout in ms; DataBlockSize is UDP payload length (min Echo Plus = 24) */
    timeout_ms = pUdpEchoPlusInfo->Timeout;
    if (timeout_ms < 1UL)
    {
        timeout_ms = 1UL;
    }
    send_len = pUdpEchoPlusInfo->DataBlockSize;
    if (send_len < UDP_ECHO_PLUS_PAYLOAD_MIN)
    {
        send_len = UDP_ECHO_PLUS_PAYLOAD_MIN;
    }
    if (send_len > (ULONG)BUF_SIZE)
    {
        send_len = BUF_SIZE;
    }

    if (uep_resolve_host(pUdpEchoPlusInfo->Host, port, pUdpEchoPlusInfo->ProtocolVersion, &res) != 0)
    {
        CcspTraceError(("getaddrinfo failed for host %s\n", pUdpEchoPlusInfo->Host));
        returnStatus = ANSC_STATUS_FAILURE;
        pMyObject->bUdpEchoPlusNotifyNeeded   = TRUE;
        pUdpEchoPlusStats->DiagStates = DSLH_TR143_DIAGNOSTIC_Error_CannotResolveHostName;
        goto EXIT;
    }

    sockfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sockfd < 0)
    {
        CcspTraceError(("Error in socket opening\n"));
        returnStatus = ANSC_STATUS_FAILURE;
        pMyObject->bUdpEchoPlusNotifyNeeded   = TRUE;
        pUdpEchoPlusStats->DiagStates = DSLH_TR143_DIAGNOSTIC_Error_Internal;
        goto EXIT;
    }

    CcspTraceInfo(("IP address used : %s\n", pUdpEchoPlusInfo->IPAddressUsed));

    /* Bind client to ephemeral local port (0); usPort is the remote server port only. */
    if (uep_bind_local_socket(sockfd, res->ai_family, pUdpEchoPlusInfo->IPAddressUsed, 0) < 0)
    {
        perror("bind failed");
        CcspTraceError(("Binding Failed\n"));
        pMyObject->bUdpEchoPlusNotifyNeeded   = TRUE;
        pUdpEchoPlusStats->DiagStates = DSLH_TR143_DIAGNOSTIC_Error_Internal;
        goto EXIT;
    }

    uep_set_so_timeout_ms(sockfd, timeout_ms);
    uep_apply_dscp(sockfd, res->ai_family, pUdpEchoPlusInfo->DSCP);

    UserGetSystemTime(&(pUdpEchoPlusStats->TestStartTime));

    pUdpEchoPlusStats->IndividualPacketResultNumberOfEntries = num_packets;
    CcspTraceInfo(("pUdpEchoPlusStats->IndividualPacketResultNumberOfEntries = %lu\n", pUdpEchoPlusStats->IndividualPacketResultNumberOfEntries));

    /* Send packets and record results */
    for (i = 0; i < num_packets; i++)
    {
        ssize_t         nbytes;
        struct timeval  send_tv;
        BOOL            matched_reply = FALSE;
        ULONG           remaining_ms;

        test_gen_sn        = 0;
        test_resp_sn       = 0;
        test_resp_recv_ts  = 0;
        test_resp_reply_ts = 0;
        server_fail_cnt    = 0;
        test_resp_packet_success = FALSE;
        memset(&PacketReceiveTime, 0, sizeof(PacketReceiveTime));

        sent_test_gen_sn++;

        memset(send_buffer, 0, sizeof(send_buffer));
        memset(rec_buffer, 0, sizeof(rec_buffer));

        /*
         * Echo Plus request payload (A.1.4):
         *   TestGenSN — client sequence; initial value is implementation-defined (here: 1, 2, …).
         *   TestRespSN / timestamps / TestRespReplyFailureCount — 0 on send; server fills response.
         *   TestIterationNumber — 1 .. NumberOfRepetitions (matches DM IndividualPacketResult index).
         */
        uep_put_be32((unsigned char *)send_buffer + UEP_OFF_TESTGEN_SN, sent_test_gen_sn);
        uep_put_be32((unsigned char *)send_buffer + UEP_OFF_TESTRESP_SN, 0);
        uep_put_be32((unsigned char *)send_buffer + UEP_OFF_TESTRESP_RECV_TS, 0);
        uep_put_be32((unsigned char *)send_buffer + UEP_OFF_TESTRESP_REPLY_TS, 0);
        uep_put_be32((unsigned char *)send_buffer + UEP_OFF_TESTRESP_FAIL_CNT, 0);
        uep_put_be32((unsigned char *)send_buffer + UEP_OFF_TEST_ITERATION, (uint32_t)(i + 1));

        UserGetSystemTime(&(PacketSendTime));
        memset(&send_tv, 0, sizeof(send_tv));
        (void)gettimeofday(&send_tv, NULL);

        if (sendto(sockfd, send_buffer, send_len, 0, res->ai_addr, res->ai_addrlen) < 0)
        {
            CcspTraceError(("UDPEchoPlus: pkt %d/%d FAIL GenSN=%lu sendto errno=%d\n",
                            i + 1, num_packets,
                            (unsigned long)sent_test_gen_sn, errno));
            /* Fix B: fail row — client GenSN valid; server fields 0 */
            pMyObject->AddEchoPlusEntry(
                (ANSC_HANDLE)pMyObject,
                sent_test_gen_sn,
                0,
                0,
                0,
                0,
                FALSE,
                TRUE,
                PacketSendTime,
                PacketReceiveTime);
            continue;
        }

        if (pMyObject->bStopUdpEchoPlusDiag)
        {
            CcspTraceError(("Diagnostics Terminated\n"));
            returnStatus = ANSC_STATUS_FAILURE;
            goto EXIT;
        }

        /*
         * Fix A: accept only a reply whose TestGenSN matches what this iteration sent.
         * Late replies for earlier GenSNs are discarded; wait until match or Timeout.
         */
        {
            ULONG discard_count = 0;
            uint32_t last_discard_gen = 0;
            ssize_t  last_nbytes = 0;

            while (!matched_reply)
            {
                ULONG elapsed_ms = uep_elapsed_ms(&send_tv);

                if (elapsed_ms >= timeout_ms)
                {
                    break;
                }
                remaining_ms = timeout_ms - elapsed_ms;
                uep_set_so_timeout_ms(sockfd, remaining_ms);

                peer_len = sizeof(peer_addr);
                nbytes = recvfrom(sockfd, rec_buffer, BUF_SIZE, 0, (struct sockaddr *)&peer_addr, &peer_len);

                if (nbytes < 0)
                {
                    if (errno == EINTR)
                    {
                        continue;
                    }
                    /* EAGAIN/EWOULDBLOCK: SO_RCVTIMEO expired for remaining budget → timeout */
                    if (errno != EAGAIN && errno != EWOULDBLOCK)
                    {
                        CcspTraceWarning(("UDPEchoPlus: pkt %d/%d GenSN=%lu recvfrom errno=%d\n",
                                          i + 1, num_packets,
                                          (unsigned long)sent_test_gen_sn, errno));
                    }
                    break;
                }

                last_nbytes = nbytes;

                if ((size_t)nbytes < UDP_ECHO_PLUS_PAYLOAD_LEGACY)
                {
                    discard_count++;
                    CcspTraceWarning(("UDPEchoPlus: pkt %d/%d GenSN=%lu short pkt len=%zd (need >= %u), discard\n",
                                      i + 1, num_packets,
                                      (unsigned long)sent_test_gen_sn, nbytes,
                                      (unsigned int)UDP_ECHO_PLUS_PAYLOAD_LEGACY));
                    continue;
                }

                {
                    const unsigned char *prx = (unsigned char *)rec_buffer;
                    uint32_t reply_gen_sn = uep_get_be32(prx + UEP_OFF_TESTGEN_SN);

                    if (reply_gen_sn != sent_test_gen_sn)
                    {
                        discard_count++;
                        last_discard_gen = reply_gen_sn;
                        CcspTraceWarning(
                            ("UDPEchoPlus: pkt %d/%d discard late/mismatch replyGen=%lu expect=%lu\n",
                             i + 1, num_packets,
                             (unsigned long)reply_gen_sn,
                             (unsigned long)sent_test_gen_sn));
                        continue;
                    }

                    UserGetSystemTime(&(PacketReceiveTime));
                    test_gen_sn        = reply_gen_sn;
                    test_resp_sn       = uep_get_be32(prx + UEP_OFF_TESTRESP_SN);
                    test_resp_recv_ts  = uep_get_be32(prx + UEP_OFF_TESTRESP_RECV_TS);
                    test_resp_reply_ts = uep_get_be32(prx + UEP_OFF_TESTRESP_REPLY_TS);
                    server_fail_cnt    = uep_get_be32(prx + UEP_OFF_TESTRESP_FAIL_CNT);
                    test_resp_packet_success = TRUE;
                    matched_reply = TRUE;
                }
            }

            /* Restore full per-packet timeout for the next send/recv cycle */
            uep_set_so_timeout_ms(sockfd, timeout_ms);

            if (!matched_reply)
            {
                /*
                 * Fix B: clean fail row — TestGenSN = what we sent; server fields 0;
                 * PacketReceiveTime unknown (already zeroed).
                 */
                test_gen_sn              = sent_test_gen_sn;
                test_resp_sn             = 0;
                test_resp_recv_ts        = 0;
                test_resp_reply_ts       = 0;
                server_fail_cnt          = 0;
                test_resp_packet_success = FALSE;
                memset(&PacketReceiveTime, 0, sizeof(PacketReceiveTime));
            }

            /* One summary line per probe: enough to audit every packet without spam. */
            if (matched_reply)
            {
                CcspTraceInfo(
                    ("UDPEchoPlus: pkt %d/%d OK GenSN=%lu RespSN=%lu len=%zd RcvTs=%lu ReplyTs=%lu FailCnt=%lu discards=%lu\n",
                     i + 1, num_packets,
                     (unsigned long)test_gen_sn,
                     (unsigned long)test_resp_sn,
                     last_nbytes,
                     (unsigned long)test_resp_recv_ts,
                     (unsigned long)test_resp_reply_ts,
                     (unsigned long)server_fail_cnt,
                     (unsigned long)discard_count));
            }
            else
            {
                CcspTraceWarning(
                    ("UDPEchoPlus: pkt %d/%d FAIL GenSN=%lu timeout/no-match discards=%lu lastDiscardGen=%lu\n",
                     i + 1, num_packets,
                     (unsigned long)sent_test_gen_sn,
                     (unsigned long)discard_count,
                     (unsigned long)last_discard_gen));
            }
        }

        pMyObject->AddEchoPlusEntry(
            (ANSC_HANDLE)pMyObject,
            test_gen_sn,
            test_resp_sn,
            test_resp_recv_ts,
            test_resp_reply_ts,
            server_fail_cnt,
            test_resp_packet_success,
            FALSE,
            PacketSendTime,
            PacketReceiveTime);

        /* InterTransmissionTime is milliseconds; AnscSleep is ms. Skip after last probe. */
        if (i + 1 < num_packets && pUdpEchoPlusInfo->InterTransmissionTime > 0)
        {
            AnscSleep(pUdpEchoPlusInfo->InterTransmissionTime);
        }

    }

    UserGetSystemTime(&(pUdpEchoPlusStats->TestEndTime));
    pMyObject->bUdpEchoPlusNotifyNeeded   = TRUE;
    pUdpEchoPlusStats->DiagStates = DSLH_TR143_DIAGNOSTIC_Completed;

    EXIT:
    if (pUdpEchoPlusStats->DiagStates == DSLH_TR143_DIAGNOSTIC_Completed)
    {
	    CcspTraceInfo(("UdpEchoPlus test completed; calculating end parameter results.\n"));
	    AnscAcquireLock(&pMyObject->EchoTableLock);
	    MaxRetrieve = AnscSListQueryDepth(&pMyObject->EchoTable);
	    AnscReleaseLock(&pMyObject->EchoTableLock);
	    
	    returnStatus = pMyObject->CalculateEchoPlusResult((ANSC_HANDLE)pMyObject, MaxRetrieve);

            getDiagnosticState(DSLH_DIAGNOSTIC_TYPE_UdpEchoPlus, CurrDiagState);
            snprintf(bufferState, sizeof(bufferState), "%d,%s,%s,ccsp_string", CCSP_COMPONENT_ID_NOTIFY_COMP, CurrDiagState, PrevDiagState);
            Notify_change("Device.IP.Diagnostics.UDPEchoDiagnostics.DiagnosticsState", bufferState);

    }
    else if((pUdpEchoPlusStats->DiagStates != DSLH_TR143_DIAGNOSTIC_None) && (pUdpEchoPlusStats->DiagStates != DSLH_TR143_DIAGNOSTIC_Requested) && (pUdpEchoPlusStats->DiagStates != DSLH_TR143_DIAGNOSTIC_Canceled))
    {
            getDiagnosticState(DSLH_DIAGNOSTIC_TYPE_UdpEchoPlus, CurrDiagState);
            snprintf(bufferState, sizeof(bufferState), "%d,%s,%s,ccsp_string", CCSP_COMPONENT_ID_NOTIFY_COMP, CurrDiagState, PrevDiagState);
            Notify_change("Device.IP.Diagnostics.UDPEchoDiagnostics.DiagnosticsState", bufferState);
    }

    // free data

    if (res)
    {
        freeaddrinfo(res);
        res = NULL;
    }
    if (sockfd >= 0)
    {
        close(sockfd);
    }

    if ( pMyObject->bUdpEchoPlusNotifyNeeded)
    {
        CosaSendDiagCompleteSignal();
    }
    
    if ( pMyObject->bStopUdpEchoPlusDiag )
    {
        DslhResetUDPEchoPlusStats((pUdpEchoPlusStats));
        pthread_mutex_lock(&UdpEchoPlusDiagMutex);
        pMyObject->bStopUdpEchoPlusDiag       = FALSE;
        pthread_cond_signal(&UdpEchoPlusDiagCond);
        pthread_mutex_unlock(&UdpEchoPlusDiagMutex);
	//Freeing EchoTable as the test was cancelled midway.
	pMyObject->PopEchoPlusEntry((ANSC_HANDLE)pMyObject);
    }


    pUdpEchoPlusStats->UpdatedAt                = AnscGetTickInSeconds();
    pMyObject->UDPEchoPlusInfo.DiagnosticsState = pUdpEchoPlusStats->DiagStates;
    pMyObject->bUdpEchoPlusNotifyNeeded         = FALSE;
    pMyObject->bIsUdpEchoPlusDiagOn             = FALSE;

    CcspTraceInfo(("The UDP Echo Plus Client stopped...\n"));
    return returnStatus;

}

/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusStartDiag
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to start UDP Echo Plus Client

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     status of operation.

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusStartDiag

    (
        ANSC_HANDLE                 hThisObject
    )
{
    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject    	= (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;

    if ( !pMyObject->bActive )
    {
        return  ANSC_STATUS_FAILURE;
    }

    if ( pMyObject->bIsUdpEchoPlusDiagOn )
    {
        return ANSC_STATUS_SUCCESS;
    }

    /* start the UDP Echo Plus Client */
    AnscSpawnTask
        (
            bbhmUdpEchoPlusStartUdpEchoTask,
            (ANSC_HANDLE)hThisObject,
            "bbhmUdpEchoPlusStartUdpEchoTask"
        );

    return  ANSC_STATUS_SUCCESS;
}

/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusStopDiag
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to stop UDP Echo Plus Client

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     status of operation.

**********************************************************************/
ANSC_STATUS
BbhmUdpEchoPlusStopDiag

    (
        ANSC_HANDLE                 hThisObject
    )
{
    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject    	= (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;
    PDSLH_UDP_ECHO_PLUS_STATS       pUdpEchoPlusStats   = (PDSLH_UDP_ECHO_PLUS_STATS)&pMyObject->UDPEchoPlusStats;
    
    if ( !pMyObject->bActive )
    {
        return ANSC_STATUS_FAILURE;
    }

    if ( pMyObject->bIsUdpEchoPlusDiagOn )
    {
        pMyObject->bStopUdpEchoPlusDiag  = TRUE;
    }
     else
    {
        /* reset the stats */
        DslhResetUDPEchoPlusStats((pUdpEchoPlusStats));
    }

    return ANSC_STATUS_SUCCESS;
}


/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_HANDLE
        BbhmUdpEchoPlusGetResult
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to get UDP Echo statistics data.

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     status of operation.

**********************************************************************/

ANSC_HANDLE
BbhmUdpEchoPlusGetResult
    (
        ANSC_HANDLE                 hThisObject
    )
{
    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject    = (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;

    return  &pMyObject->UDPEchoPlusStats;
}


/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusRetrieveResult
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to retrieve UDP Echo Plus Client result

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     status of operation.

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusRetrieveResult
    (
        ANSC_HANDLE                 hThisObject
    )
{
    UNREFERENCED_PARAMETER(hThisObject);

    return  ANSC_STATUS_SUCCESS;
}


/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_HANDLE
        BbhmUdpEchoPlusGetConfig
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to get the UDP Echo Plus Client Config

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     The current UDP Echo Plus Client Config

**********************************************************************/

ANSC_HANDLE
BbhmUdpEchoPlusGetConfig

    (
        ANSC_HANDLE                 hThisObject
    )
{
    PBBHM_UDP_ECHOPLUS_OBJECT        pMyObject    	= (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;
    PDSLH_TR143_UDP_ECHO_PLUS_INFO   pUdpEchoPlusInfo 	= (PDSLH_TR143_UDP_ECHO_PLUS_INFO)&pMyObject->UDPEchoPlusInfo;
    PDSLH_TR143_UDP_ECHO_PLUS_INFO   pHandle      	= NULL;


    pHandle = (PDSLH_TR143_UDP_ECHO_PLUS_INFO)AnscAllocateMemory(sizeof(DSLH_TR143_UDP_ECHO_PLUS_INFO));

    if ( pHandle != NULL )
    {
        DslhInitUDPEchoPlusInfo(pHandle);

	AnscCopyString(pHandle->Interface, pUdpEchoPlusInfo->Interface);
        AnscCopyString(pHandle->Host, pUdpEchoPlusInfo->Host);
        AnscCopyString(pHandle->ProtocolVersion, pUdpEchoPlusInfo->ProtocolVersion);
        AnscCopyString(pHandle->IPAddressUsed, pUdpEchoPlusInfo->IPAddressUsed);
        pHandle->DiagnosticsState               = pUdpEchoPlusInfo->DiagnosticsState;
        pHandle->Port                           = pUdpEchoPlusInfo->Port;
        pHandle->NumberOfRepetitions            = pUdpEchoPlusInfo->NumberOfRepetitions;
        pHandle->Timeout                        = pUdpEchoPlusInfo->Timeout;
        pHandle->DataBlockSize                  = pUdpEchoPlusInfo->DataBlockSize;
        pHandle->DSCP                           = pUdpEchoPlusInfo->DSCP;
        pHandle->InterTransmissionTime          = pUdpEchoPlusInfo->InterTransmissionTime;
        pHandle->EnableIndividualPacketResults  = pUdpEchoPlusInfo->EnableIndividualPacketResults;
    }

    return pHandle;
}

/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusSetConfig
            (
                ANSC_HANDLE                 hThisObject,
                ANSC_HANDLE                 hDslhDiagInfo
            );

    description:

        This function is called to set the configuration changes.If
        the diagnostic process is ongoing, it will be stopped first.

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

                ANSC_HANDLE                 hDslhDiagInfo
                The new config information

    return:     The status of operation

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusSetConfig

    (
        ANSC_HANDLE                 hThisObject,
        ANSC_HANDLE                 hDslhDiagInfo
    )
{
    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject    	= (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;
    PDSLH_TR143_UDP_ECHO_PLUS_INFO  pUdpEchoPlusInfo 	= (PDSLH_TR143_UDP_ECHO_PLUS_INFO)&pMyObject->UDPEchoPlusInfo;
    PDSLH_TR143_UDP_ECHO_PLUS_INFO  pHandle      	= (PDSLH_TR143_UDP_ECHO_PLUS_INFO)hDslhDiagInfo;

    if ( pMyObject->bIsUdpEchoPlusDiagOn )
    {
        pMyObject->StopDiag(pMyObject);
    }

    AnscCopyString(pUdpEchoPlusInfo->Interface, pHandle->Interface);
    AnscCopyString(pUdpEchoPlusInfo->Host, pHandle->Host);
    AnscCopyString(pUdpEchoPlusInfo->ProtocolVersion, pHandle->ProtocolVersion);
    AnscCopyString(pUdpEchoPlusInfo->IPAddressUsed, pHandle->IPAddressUsed);
    pUdpEchoPlusInfo->DiagnosticsState              = pHandle->DiagnosticsState;
    pUdpEchoPlusInfo->Port                          = pHandle->Port;
    pUdpEchoPlusInfo->NumberOfRepetitions           = pHandle->NumberOfRepetitions;
    pUdpEchoPlusInfo->Timeout                       = pHandle->Timeout;
    pUdpEchoPlusInfo->DataBlockSize                 = pHandle->DataBlockSize;
    pUdpEchoPlusInfo->DSCP                          = pHandle->DSCP;
    pUdpEchoPlusInfo->InterTransmissionTime         = pHandle->InterTransmissionTime;
    pUdpEchoPlusInfo->EnableIndividualPacketResults = pHandle->EnableIndividualPacketResults;
    pUdpEchoPlusInfo->UpdatedAt                     = pHandle->UpdatedAt;

    return ANSC_STATUS_SUCCESS;
}

/**********************************************************************

    caller:     owner of this object

    prototype:

       ANSC_STATUS
       BbhmUdpEchoPlusSetDiagState
          (
               ANSC_HANDLE                 hThisObject,
               ULONG                       ulDiagState
            );

    description:

        This function is called to set the Download Diagnostics State

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

                ANSC_HANDLE                 ulDiagState
                The Disgnostic State being set.

    return:     The status of the operation;

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusSetDiagState

    (
        ANSC_HANDLE                 hThisObject,
        ULONG                       ulDiagState
    )
{

    PBBHM_UDP_ECHOPLUS_OBJECT       pMyObject           = (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;
    PDSLH_TR143_UDP_ECHO_PLUS_INFO  pUdpEchoPlusInfo    = (PDSLH_TR143_UDP_ECHO_PLUS_INFO)&pMyObject->UDPEchoPlusInfo;

    pUdpEchoPlusInfo->DiagnosticsState = ulDiagState;

    if ( DSLH_TR143_DIAGNOSTIC_Requested != ulDiagState )
    {
       pMyObject->UDPEchoPlusInfo.DiagnosticsState = ulDiagState;
    }

    return  ANSC_STATUS_SUCCESS;
}

