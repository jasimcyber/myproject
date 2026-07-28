

ExtremeXOS® and Switch Engine™ SNMP
## Traps Reference
for Version 32.1
9037494-00 Rev AA
## June 2022

Copyright © 2022 Extreme Networks, Inc. All rights reserved.
## Legal Notice
Extreme Networks, Inc. reserves the right to make changes in specifications and other information
contained in this document and its website without prior notice. The reader should in all cases
consult representatives of Extreme Networks to determine whether any such changes have been
made.
The hardware, firmware, software or any specifications described or referred to in this document
are subject to change without notice.
## Trademarks
Extreme Networks and the Extreme Networks logo are trademarks or registered trademarks of
Extreme Networks, Inc. in the United States and/or other countries.
All other names (including any product names) mentioned in this document are the property of
their respective owners and may be trademarks or registered trademarks of their respective
companies/owners.
For additional information on Extreme Networks trademarks, see: www.extremenetworks.com/
company/legal/trademarks
## Open Source Declarations
Some software files have been licensed under certain open source or third-party licenses. End-
user license agreements and open source declarations can be found at: https://
www.extremenetworks.com/support/policies/open-source-declaration/

Table of Contents
Preface......................................................................................................................................................... 4
ExtremeXOS Traps...................................................................................................................................... 8
EXOS Basic Traps........................................................................................................................................ 9
BGP Traps.................................................................................................................................................. 30
Configuration Management Traps.......................................................................................................... 33
ERPS Traps................................................................................................................................................ 36
Enterasys Traps......................................................................................................................................... 39
extreme Traps........................................................................................................................................... 55
IPv6 Traps.................................................................................................................................................155
IS-IS Traps................................................................................................................................................ 157
LLDP Traps............................................................................................................................................... 175
MPLS Traps............................................................................................................................................... 178
MSDP Traps.............................................................................................................................................. 196
ONEPolicy Traps......................................................................................................................................199
OSPF Traps...............................................................................................................................................201
PoE Traps..................................................................................................................................................217
SNMPv3 Traps.......................................................................................................................................... 221
STP Traps................................................................................................................................................. 224
VRRP Traps.............................................................................................................................................. 227
Index........................................................................................................................................................ 230
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1
iii

## Preface
Read the following topics to learn about:
•The meanings of text formats used in this document.
•Where you can find additional information and help.
•How to reach us with questions and comments.
## Text Conventions
Unless otherwise noted, information in this document applies to all supported environments for the
products in question. Exceptions, like command keywords associated with a specific software version,
are identified in the text.
When a feature, function, or operation pertains to a specific hardware product, the product name is
used. When features, functions, and operations are the same across an entire product family, such as
ExtremeSwitching switches or SLX routers, the product is referred to as the switch or the router.
Table 1: Notes and warnings
IconNotice typeAlerts you to...
TipHelpful tips and notices for using the product
NoteUseful information or instructions
ImportantImportant features or instructions
CautionRisk of personal injury, system damage, or loss of data
WarningRisk of severe personal injury
4ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

## Table 2: Text
ConventionDescription
screen displays
This typeface indicates command syntax, or represents information as
it is displayed on the screen.
The words enter and typeWhen you see the word enter in this guide, you must type something,
and then press the Return or Enter key. Do not press the Return or
Enter key when an instruction simply says type.
Key namesKey names are written in boldface, for example Ctrl or Esc. If you must
press two or more keys simultaneously, the key names are linked with a
plus sign (+). Example: Press Ctrl+Alt+Del
Words in italicized typeItalics emphasize a point or denote new terms at the place where they
are defined in the text. Italics are also used when referring to
publication titles.
New information. In a PDF, this is searchable text.
Table 3: Command syntax
ConventionDescription
bold textBold text indicates command names, keywords, and command options.
italic textItalic text indicates variable content.
## [ ]
Syntax components displayed within square brackets are optional.
Default responses to system prompts are enclosed in square brackets.
{ x | y | z }
A choice of required parameters is enclosed in curly brackets separated
by vertical bars. You must select one of the options.
x | y
A vertical bar separates mutually exclusive elements.
## < >
Nonprinting characters, such as passwords, are enclosed in angle
brackets.
...Repeat the previous element, for example, member[member...].
\In command examples, the backslash indicates a “soft” line break.
When a backslash separates two lines of a command input, enter the
entire command at the prompt without the backslash.
Documentation and Training
Find Extreme Networks product information at the following locations:
## Current Product Documentation
## Release Notes
Hardware and software compatibility for Extreme Networks products
## Extreme Optics Compatibility
Other resources such as white papers, data sheets, and case studies
Extreme Networks offers product training courses, both online and in person, as well as specialized
certifications. For details, visit www.extremenetworks.com/education/.
## Preface
Documentation and Training
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.15

Help and Support
If you require assistance, contact Extreme Networks using one of the following methods:
## Extreme Portal
Search the GTAC (Global Technical Assistance Center) knowledge base; manage support cases and
service contracts; download software; and obtain product licensing, training, and certifications.
## The Hub
A forum for Extreme Networks customers to connect with one another, answer questions, and share
ideas and feedback. This community is monitored by Extreme Networks employees, but is not
intended to replace specific guidance from GTAC.
Call GTAC
For immediate support: (800) 998 2408 (toll-free in U.S. and Canada) or 1 (408) 579 2826. For the
support phone number in your country, visit: www.extremenetworks.com/support/contact
Before contacting Extreme Networks for technical support, have the following information ready:
•Your Extreme Networks service contract number, or serial numbers for all involved Extreme
Networks products
•A description of the failure
•A description of any actions already taken to resolve the problem
•A description of your network environment (such as layout, cable type, other relevant environmental
information)
•Network load at the time of trouble (if known)
•The device history (for example, if you have returned the device before, or if this is a recurring
problem)
•Any related RMA (Return Material Authorization) numbers
Subscribe to Product Announcements
You can subscribe to email notifications for product and software release announcements, Field
Notices, and Vulnerability Notices.
-    Go to The Hub.
-   In the list of categories, expand the Product Announcements list.
-   Select a product for which you would like to receive notifications.
## 4.   Select Subscribe.
-   To select additional products, return to the Product Announcements list and repeat steps 3 and 4.
You can modify your product selections or unsubscribe at any time.
## Send Feedback
The Information Development team at Extreme Networks has made every effort to ensure that this
document is accurate, complete, and easy to use. We strive to improve our documentation to help you
in your work, so we want to hear from you. We welcome all feedback, but we especially want to know
about:
•Content errors, or confusing or conflicting information.
Help and Support
## Preface
6ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

•Improvements that would help you find relevant information.
•Broken links or usability issues.
To send feedback, do either of the following:
•Access the feedback form at https://www.extremenetworks.com/documentation-feedback/.
•Email us at documentation@extremenetworks.com.
Provide the publication title, part number, and as much detail as possible, including the topic heading
and page number if applicable, as well as your suggestions for improvement.
PrefaceSend Feedback
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.17

ExtremeXOS Traps
The following sections contain catalogs of trap messages in ExtremeXOS and Switch Engine version
## 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
8ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

EXOS Basic Traps
asyncQGrowing on page 10
dot1agCfmFaultAlarm on page 11
downloadImageTrap on page 12
installImageTrap on page 13
linkDown on page 14
linkUp on page 15
mefSoamAvailabilityChangeAlarm on page 16
mefSoamDmSessionStartStopAlarm on page 17
mefSoamLMSessionStartStopAlarm on page 18
mefSoamPmThresholdCrossingAlarm on page 19
noMoreMemory on page 21
pimNeighborLoss on page 22
pingProbeFailed on page 23
pingTestCompleted on page 24
pingTestFailed on page 25
traceRoutePathChange on page 26
traceRouteTestCompleted on page 27
traceRouteTestFailed on page 28
upmProfileEventExecution on page 29
The following topics are a catalog of the trap messages associated with basic ExtremeXOS 32.1 features,
for example the ping and traceroute commands.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1
## 9

asyncQGrowing
## Description
async queue is growing. Logged messages will provide more information related to growing async
queue. MIB have limitation to provide real-time information.
Object ID
## 1.3.6.1.4.1.1916.4.15.0.2
Trap    : asyncQGrowing
Objects : {  sysUpTime, sysDescr }
## OID     : "1.3.6.1.4.1.1916.4.15.0.2"
object  : sysUpTime                        type : TimeTicks
object  : sysDescr                         type : DisplayString
asyncQGrowingEXOS Basic Traps
10ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

dot1agCfmFaultAlarm
## Description
A MEP has a persistent defect condition. A notification (fault alarm) is sent to the management entity
with the OID of the MEP that has detected the fault.
Whenever a MEP has a persistent defect, it may or may not generate a Fault Alarm to warn the system
administrator of the problem, as controlled by the MEP Fault Notification Generator State Machine and
associated Managed Objects. Only the highest-priority defect, as shown in Table 20-1, is reported in the
## Fault Alarm.
If a defect with a higher priority is raised after a Fault Alarm has been issued, another Fault Alarm is
issued.
The management entity receiving the notification can identify the system from the network source
address of the notification, and can identify the MEP reporting the defect by the indices in the OID of
the dot1agCfmMepHighestPrDefect variable in the notification:
dot1agCfmMdIndex
Also the index of the MEP's Maintenance Domain table entry (dot1agCfmMdTable).
dot1agCfmMaIndex
Also an index (with the MD table index) of the MEP's Maintenance Association network table entry
(dot1agCfmMaNetTable), and (with the MD table index and component ID) of the MEP's MA
component table entry (dot1agCfmMaCompTable).
dot1agCfmMepIdentifier
MEP Identifier and final index into the MEP table (dot1agCfmMepTable).
Object ID
## 1.3.111.2.802.1.1.8.0.1
Trap    : dot1agCfmFaultAlarm
Objects : {  dot1agCfmMepHighestPrDefect }
## OID     : "1.3.111.2.802.1.1.8.0.1"
object  : dot1agCfmMepHighestPrDefect      type : Dot1agCfmHighestDefectPri
EXOS Basic Traps
dot1agCfmFaultAlarm
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.111

downloadImageTrap
## Description
This notification indicates the status of the last/current download operation.
Object ID
## 1.3.6.1.4.1.1916.1.1.1.45.2.1
Trap    : downloadImageTrap
Objects : {  extremeDownloadImageSlotId, extremeDownloadImageStatus,
extremeDownloadImageFilename, extremeDownloadImagePartition,
extremeDownloadImageStartTime }
## OID     : "1.3.6.1.4.1.1916.1.1.1.45.2.1"
object  : extremeDownloadImageStartTime    type : DisplayString
object  : extremeDownloadImagePartition    type : INTEGER
object  : extremeDownloadImageFilename     type : DisplayString
object  : extremeDownloadImageStatus       type : INTEGER
object  : extremeDownloadImageSlotId       type : INTEGER
downloadImageTrapEXOS Basic Traps
12ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

installImageTrap
## Description
This notification indicates the status of the last/current install operation.
Object ID
## 1.3.6.1.4.1.1916.1.1.1.45.2.2
Trap    : installImageTrap
Objects : {  extremeInstallImageSlotId, extremeInstallImageStatus,
extremeInstallImageFilename, extremeInstallImagePartition, extremeInstallImageStartTime }
## OID     : "1.3.6.1.4.1.1916.1.1.1.45.2.2"
object  : extremeInstallImageStartTime     type : DisplayString
object  : extremeInstallImagePartition     type : INTEGER
object  : extremeInstallImageFilename      type : DisplayString
object  : extremeInstallImageStatus        type : INTEGER
object  : extremeInstallImageSlotId        type : INTEGER
EXOS Basic TrapsinstallImageTrap
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.113

linkDown
## Description
A linkDown trap signifies that the SNMP entity, acting in an agent role, has detected that the
ifOperStatus object for one of its communication links is about to enter the down state from some other
state (but not from the notPresent state). This other state is indicated by the included value of
ifOperStatus.
Object ID
## 1.3.6.1.6.3.1.1.5.3
Trap    : linkDown
Objects : {  ifIndex, ifAdminStatus, ifOperStatus }
## OID     : "1.3.6.1.6.3.1.1.5.3"
object  : ifIndex                          type : INTEGER
object  : ifAdminStatus                    type : INTEGER
object  : ifOperStatus                     type : INTEGER
linkDownEXOS Basic Traps
14ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

linkUp
## Description
A linkUp trap signifies that the SNMP entity, acting in an agent role, has detected that the ifOperStatus
object for one of its communication links left the down state and transitioned into some other state (but
not into the notPresent state). This other state is indicated by the included value of ifOperStatus.
Object ID
## 1.3.6.1.6.3.1.1.5.4
Trap    : linkUp
Objects : {  ifIndex, ifAdminStatus, ifOperStatus }
## OID     : "1.3.6.1.6.3.1.1.5.4"
object  : ifIndex                          type : INTEGER
object  : ifAdminStatus                    type : INTEGER
object  : ifOperStatus                     type : INTEGER
EXOS Basic TrapslinkUp
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.115

mefSoamAvailabilityChangeAlarm
## Description
An mefSoamAvailabilityChangeAlarm notification is sent when the state of
mefSoamLmMeasuredStatsAvailForwardStatus or mefSoamLmMeasuredStatsAvailBackwardStatus
changes.
The management entity that receives the notification can identify the system from the network source
address of the notification, and can identify the PM session reporting the change by the indices in the
OID mefSoamLmMeasuredStatsAvailForwardLastTransitionTime, including dot1agCfmMdIndex,
dot1agCfmMaIndex, dot1agCfmMepIdentifier, and mefSoamLmCfgIndex.
An agent is not to generate more than one mefSoamAvailabilityChangeAlarm 'notification-event' in a
given time interval per PM session as specified by the mefSoamPmNotificationCfgAlarmInterval. A
'notification-event' is the transmission of a single notification to a list of notification destinations.
If additional availability state changes occur within the mefSoamPmNotificationCfgAlarmInterval
period, then notification generation for these changes are suppressed by the agent until the current
alarm interval expires. At the end of an alarm interval period, one notification-event is generated if any
availability state changes occurred since the start of the alarm interval period. In such a case, another
alarm interval period is started right away.
Object ID
## 1.3.6.1.4.1.15007.1.3.0.1
Trap    : mefSoamAvailabilityChangeAlarm
Objects : {  mefSoamPmNotificationObjDateAndTime,
mefSoamLmMeasuredStatsAvailForwardStatus, mefSoamLmMeasuredStatsAvailBackwardStatus,
mefSoamLmMeasuredStatsAvailForwardLastTransitionTime,
mefSoamLmMeasuredStatsAvailBackwardLastTransitionTime,
mefSoamLmCurrentAvailStatsForwardAvailable, mefSoamLmCurrentAvailStatsForwardUnavailable,
mefSoamLmCurrentAvailStatsBackwardAvailable,
mefSoamLmCurrentAvailStatsBackwardUnavailable, mefSoamPmNotificationObjDestinationMep,
mefSoamPmNotificationObjPriority }
## OID     : "1.3.6.1.4.1.15007.1.3.0.1"
object  : mefSoamPmNotificationObjPriority                      type : Unsigned32
object  : mefSoamPmNotificationObjDestinationMep                type : MacAddress
object  : mefSoamLmCurrentAvailStatsBackwardUnavailable         type : Gauge32
object  : mefSoamLmCurrentAvailStatsBackwardAvailable           type : Gauge32
object  : mefSoamLmCurrentAvailStatsForwardUnavailable          type : Gauge32
object  : mefSoamLmCurrentAvailStatsForwardAvailable            type : Gauge32
object  : mefSoamLmMeasuredStatsAvailBackwardLastTransitionTime type : DateAndTime
object  : mefSoamLmMeasuredStatsAvailForwardLastTransitionTime  type : DateAndTime
object  : mefSoamLmMeasuredStatsAvailBackwardStatus             type :
MefSoamTcAvailabilityType
object  : mefSoamLmMeasuredStatsAvailForwardStatus              type :
MefSoamTcAvailabilityType
object  : mefSoamPmNotificationObjDateAndTime                   type : DateAndTime
mefSoamAvailabilityChangeAlarm
EXOS Basic Traps
16ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mefSoamDmSessionStartStopAlarm
## Description
An mefSoamDmSessionStartStopAlarm notification is sent when the state of
mefSoamDmCfgSessionStatus changes.
The management entity that receives the notification can identify the system from the network source
address of the notification, and can identify the individual PM session reporting the start/stop by the
indices in the OID mefSoamDmCfgSessionStatus, including dot1agCfmMdIndex, dot1agCfmMaIndex,
dot1agCfmMepIdentifier, and mefSoamDmCfgIndex.
An agent is not to generate more than one mefSoamDmSessionStartStopAlarm 'notification-event' in a
given time interval per DM session as specified by mefSoamPmNotificationCfgAlarmInterval. A
'notification-event' is the transmission of a single notification to a list of notification destinations.
If additional operational state changes occur within the mefSoamPmNotificationCfgAlarmInterval
period, then notification generation for these changes are suppressed by the agent until the current
alarm interval expires. At the end of an alarm interval period, one notification-event is generated if any
operational state changes occurred since the start of the alarm interval period. In such a case, another
alarm interval period is started right away.
Object ID
## 1.3.6.1.4.1.15007.1.3.0.3
Trap    : mefSoamDmSessionStartStopAlarm
Objects : {  mefSoamDmCfgSessionStatus, mefSoamPmNotificationObjDateAndTime,
mefSoamPmNotificationObjDestinationMep }
## OID     : "1.3.6.1.4.1.15007.1.3.0.3"
object  : mefSoamPmNotificationObjDestinationMep type : MacAddress
object  : mefSoamPmNotificationObjDateAndTime    type : DateAndTime
object  : mefSoamDmCfgSessionStatus              type : MefSoamTcStatusType
EXOS Basic Traps
mefSoamDmSessionStartStopAlarm
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.117

mefSoamLMSessionStartStopAlarm
## Description
An mefSoamLmSessionStartStopAlarm notification is sent when the state of
mefSoamLmCfgSessionStatus changes.
The management entity that receives the notification can identify the system from the network source
address of the notification, and can identify the individual PM session reporting the start/stop by the
indices in the OID mefSoamLmCfgSessionStatus, including dot1agCfmMdIndex, dot1agCfmMaIndex,
dot1agCfmMepIdentifier, and mefSoamLmCfgIndex.
An agent is not to generate more than one mefSoamLmSessionStartStopAlarm 'notification-event' in a
given time interval per LM session as specified by the mefSoamPmNotificationCfgAlarmInterval. A
'notification-event' is the transmission of a single notification to a list of notification destinations.
If additional operational state changes occur within the mefSoamPmNotificationCfgAlarmInterval
period, then notification generation for these changes are be suppressed by the agent until the current
alarm interval expires. At the end of an alarm interval period, one notification-event is generated if any
operational state changes occurred since the start of the alarm interval period. In such a case, another
alarm interval period is started right away.
Object ID
## 1.3.6.1.4.1.15007.1.3.0.2
Trap    : mefSoamLmSessionStartStopAlarm
Objects : {  mefSoamLmCfgSessionStatus, mefSoamPmNotificationObjDateAndTime,
mefSoamPmNotificationObjDestinationMep }
## OID     : "1.3.6.1.4.1.15007.1.3.0.2"
object  : mefSoamPmNotificationObjDestinationMep type : MacAddress
object  : mefSoamPmNotificationObjDateAndTime    type : DateAndTime
object  : mefSoamLmCfgSessionStatus              type : MefSoamTcStatusType
mefSoamLMSessionStartStopAlarm
EXOS Basic Traps
18ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mefSoamPmThresholdCrossingAlarm
## Description
An mefSoamPmThresholdCrossingAlarm notification is sent if the following conditions are met for a
particular type.
For an aboveAlarm five conditions need to be met:
a) measurement of the parameter is enabled via mefSoamLmCfgMeasurementEnable for a LM crossing
or mefSoamDmCfgMeasurementEnable for a DM crossing; and
b) the parameter threshold is configured in the mefSoamLmThresholdCfgTable or
mefSoamDmThresholdCfgTable; and
c) the threshold crossing type of bPmThresholdAboveAlarm is enabled; and
d) the measured value of the parameter exceeds the value configured in the
mefSoamLmThresholdCfgTable for a LM crossing entry or mefSoamDmThresholdCfgTable for a DM
crossing entry for a type of bPmThresholdAboveAlarm; and
e) no previous mefSoamPmThresholdCrossingAlarm notifications with type aboveAlarm have been sent
relating to the same threshold in the mefSoamLmThresholdCfgTable or mefSoamDmThresholdCfgTable
and the same parameter, during this Measurement Interval.
For a setAlarm five conditions need to be met:
a) measurement of the parameter is enabled via mefSoamLmCfgMeasurementEnable for a LM crossing
or mefSoamDmCfgMeasurementEnable for a DM crossing; and
b) the parameter threshold is configured in the mefSoamLmThresholdCfgTable or
mefSoamDmThresholdCfgTable; and
c) the threshold crossing type of bPmThresholdSetClearAlarm is enabled; and
d) the measured value of the parameter exceeds the value configured in the
mefSoamLmThresholdCfgTable for a LM crossing entry or mefSoamDmThresholdCfgTable for a DM
crossing entry for a type of bPmThresholdSetClearAlarm for the Measurement Interval; and
e) the previous measured value did not exceed the value configured in the
mefSoamLmThresholdCfgTable for a LM crossing entry or mefSoamDmThresholdCfgTable for a DM
crossing entry for a type of bPmThresholdSetClearAlarm.
For a clearAlarm five conditions need to be met:
a) measurement of the parameter is enabled via mefSoamLmCfgMeasurementEnable for a LM crossing
or mefSoamDmCfgMeasurementEnable for a DM crossing; and
b) the parameter threshold is configured in the mefSoamLmThresholdCfgTable or
mefSoamDmThresholdCfgTable; and
c) the threshold crossing type of bPmThresholdSetClearAlarm is enabled; and
EXOS Basic Traps
mefSoamPmThresholdCrossingAlarm
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.119

d) the measured value of the parameter did not exceed the value configured in the
mefSoamLmThresholdCfgTable for a LM crossing entry or mefSoamDmThresholdCfgTable for a DM
crossing entry for a type of bPmThresholdSetClearAlarm for the Measurement Interval; and
e) the previous measured value did exceed the value configured in the mefSoamLmThresholdCfgTable
for a LM crossing entry or mefSoamDmThresholdCfgTable for a DM crossing entry for a type of
bPmThresholdSetClearAlarm.
In the case of thresholds applied to a maximum or average measurement counter, the previous
measured value is the value of the counter at the end of the preceding Measurement Interval. In the
case of thresholds applied to the last measured value, it is the previous measured value.
The management entity that receives the notification can identify the system from the network source
address of the notification, and can identify the LM or DM session reporting the threshold crossing by
the indices in the mefSoamPmNotificationCfgThresholdId object, including dot1agCfmMdIndex,
dot1agCfmMaIndex, dot1agCfmMepIdentifier, and the mefSoamLmCfgIndex or mefSoamDmCfgIndex.
An agent is not to generate more than one mefSoamLmThresholdCrossingAlarm 'notification-event' of
a given type per LM or DM session as specified by mefSoamPmNotificationCfgAlarmInterval. A
'notification-event' is the transmission of a single notification to a list of notification destinations.
If additional threshold crossing events occur within the mefSoamPmNotificationCfgAlarmInterval
period, then notification generation for these changes are suppressed by the agent until the current
alarm interval expires. At the end of an alarm interval period, one notification-event is generated if any
threshold crossing events occurred since the start of the alarm interval period. In such a case, another
alarm interval period is started right away.
Object ID
## 1.3.6.1.4.1.15007.1.3.0.4
Trap    : mefSoamPmThresholdCrossingAlarm
Objects : {  mefSoamPmNotificationObjCrossingType, mefSoamPmNotificationObjThresholdId,
mefSoamPmNotificationObjThresholdConfig, mefSoamPmNotificationObjThresholdValue,
mefSoamPmNotificationObjSuspect, mefSoamPmNotificationObjDateAndTime,
mefSoamPmNotificationObjDestinationMep }
## OID     : "1.3.6.1.4.1.15007.1.3.0.4"
object  : mefSoamPmNotificationObjDestinationMep  type : MacAddress
object  : mefSoamPmNotificationObjDateAndTime     type : DateAndTime
object  : mefSoamPmNotificationObjSuspect         type : TruthValue
object  : mefSoamPmNotificationObjThresholdValue  type : Unsigned32
object  : mefSoamPmNotificationObjThresholdConfig type : Unsigned32
object  : mefSoamPmNotificationObjThresholdId     type : ObjectID
object  : mefSoamPmNotificationObjCrossingType    type : INTEGER
Object ID
EXOS Basic Traps
20ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

noMoreMemory
## Description
Memory full, no more momory. System memory is depleted.
Object ID
## 1.3.6.1.4.1.1916.4.15.0.1
Trap    : noMoreMemory
Objects : {  sysUpTime, sysDescr }
## OID     : "1.3.6.1.4.1.1916.4.15.0.1"
object  : sysUpTime                        type : TimeTicks
object  : sysDescr                         type : DisplayString
EXOS Basic TrapsnoMoreMemory
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.121

pimNeighborLoss
## Description
A pimNeighborLoss trap signifies the loss of an adjacency with a neighbor. This trap should be
generated when the neighbor timer expires, and the router has no other neighbors on the same
interface with a lower IP address than itself.
Object ID
## 1.3.6.1.3.61.1.0.1
Trap    : pimNeighborLoss
Objects : {  pimNeighborIfIndex }
## OID     : "1.3.6.1.3.61.1.0.1"
object  : pimNeighborIfIndex               type : InterfaceIndex
pimNeighborLossEXOS Basic Traps
22ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

pingProbeFailed
## Description
Generated when a probe failure is detected, when the corresponding pingCtlTrapGeneration object is
set to probeFailure(0), subject to the value of pingCtlTrapProbeFailureFilter. The object
pingCtlTrapProbeFailureFilter can be used to specify the number of consecutive probe failures that are
required before this notification can be generated.
Object ID
## 1.3.6.1.2.1.80.0.1
Trap    : pingProbeFailed
Objects : {  pingCtlTargetAddressType, pingCtlTargetAddress, pingResultsOperStatus,
pingResultsIpTargetAddressType, pingResultsIpTargetAddress, pingResultsMinRtt,
pingResultsMaxRtt, pingResultsAverageRtt, pingResultsProbeResponses,
pingResultsSentProbes, pingResultsRttSumOfSquares, pingResultsLastGoodProbe }
## OID     : "1.3.6.1.2.1.80.0.1"
object  : pingResultsLastGoodProbe         type : DateAndTime
object  : pingResultsRttSumOfSquares       type : Unsigned32
object  : pingResultsSentProbes            type : Unsigned32
object  : pingResultsProbeResponses        type : Unsigned32
object  : pingResultsAverageRtt            type : Unsigned32
object  : pingResultsMaxRtt                type : Unsigned32
object  : pingResultsMinRtt                type : Unsigned32
object  : pingResultsIpTargetAddress       type : InetAddress
object  : pingResultsIpTargetAddressType   type : InetAddressType
object  : pingResultsOperStatus            type : INTEGER
object  : pingCtlTargetAddress             type : InetAddress
object  : pingCtlTargetAddressType         type : InetAddressType
EXOS Basic Traps
pingProbeFailed
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.123

pingTestCompleted
## Description
Generated at the completion of a ping test when the corresponding pingCtlTrapGeneration object has
the testCompletion(2) bit set.
Object ID
## 1.3.6.1.2.1.80.0.3
Trap    : pingTestCompleted
Objects : {  pingCtlTargetAddressType, pingCtlTargetAddress, pingResultsOperStatus,
pingResultsIpTargetAddressType, pingResultsIpTargetAddress, pingResultsMinRtt,
pingResultsMaxRtt, pingResultsAverageRtt, pingResultsProbeResponses,
pingResultsSentProbes, pingResultsRttSumOfSquares, pingResultsLastGoodProbe }
## OID     : "1.3.6.1.2.1.80.0.3"
object  : pingResultsLastGoodProbe         type : DateAndTime
object  : pingResultsRttSumOfSquares       type : Unsigned32
object  : pingResultsSentProbes            type : Unsigned32
object  : pingResultsProbeResponses        type : Unsigned32
object  : pingResultsAverageRtt            type : Unsigned32
object  : pingResultsMaxRtt                type : Unsigned32
object  : pingResultsMinRtt                type : Unsigned32
object  : pingResultsIpTargetAddress       type : InetAddress
object  : pingResultsIpTargetAddressType   type : InetAddressType
object  : pingResultsOperStatus            type : INTEGER
object  : pingCtlTargetAddress             type : InetAddress
object  : pingCtlTargetAddressType         type : InetAddressType
pingTestCompleted
EXOS Basic Traps
24ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

pingTestFailed
## Description
Generated when a ping test is determined to have failed, when the corresponding
pingCtlTrapGeneration object is set to testFailure(1). In this instance, pingCtlTrapTestFailureFilter should
specify the number of probes in a test required to have failed in order to consider the test failed.
Object ID
## 1.3.6.1.2.1.80.0.2
Trap    : pingTestFailed
Objects : {  pingCtlTargetAddressType, pingCtlTargetAddress, pingResultsOperStatus,
pingResultsIpTargetAddressType, pingResultsIpTargetAddress, pingResultsMinRtt,
pingResultsMaxRtt, pingResultsAverageRtt, pingResultsProbeResponses,
pingResultsSentProbes, pingResultsRttSumOfSquares, pingResultsLastGoodProbe }
## OID     : "1.3.6.1.2.1.80.0.2"
object  : pingResultsLastGoodProbe         type : DateAndTime
object  : pingResultsRttSumOfSquares       type : Unsigned32
object  : pingResultsSentProbes            type : Unsigned32
object  : pingResultsProbeResponses        type : Unsigned32
object  : pingResultsAverageRtt            type : Unsigned32
object  : pingResultsMaxRtt                type : Unsigned32
object  : pingResultsMinRtt                type : Unsigned32
object  : pingResultsIpTargetAddress       type : InetAddress
object  : pingResultsIpTargetAddressType   type : InetAddressType
object  : pingResultsOperStatus            type : INTEGER
object  : pingCtlTargetAddress             type : InetAddress
object  : pingCtlTargetAddressType         type : InetAddressType
EXOS Basic Traps
pingTestFailed
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.125

traceRoutePathChange
## Description
The path to a target has changed.
Object ID
## 1.3.6.1.2.1.81.0.1
Trap    : traceRoutePathChange
Objects : {  traceRouteCtlTargetAddressType, traceRouteCtlTargetAddress,
traceRouteResultsIpTgtAddrType, traceRouteResultsIpTgtAddr }
## OID     : "1.3.6.1.2.1.81.0.1"
object  : traceRouteResultsIpTgtAddr       type : InetAddress
object  : traceRouteResultsIpTgtAddrType   type : InetAddressType
object  : traceRouteCtlTargetAddress       type : InetAddress
object  : traceRouteCtlTargetAddressType   type : InetAddressType
traceRoutePathChangeEXOS Basic Traps
26ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

traceRouteTestCompleted
## Description
The path to a target has just been determined.
Object ID
## 1.3.6.1.2.1.81.0.3
Trap    : traceRouteTestCompleted
Objects : {  traceRouteCtlTargetAddressType, traceRouteCtlTargetAddress,
traceRouteResultsIpTgtAddrType, traceRouteResultsIpTgtAddr }
## OID     : "1.3.6.1.2.1.81.0.3"
object  : traceRouteResultsIpTgtAddr       type : InetAddress
object  : traceRouteResultsIpTgtAddrType   type : InetAddressType
object  : traceRouteCtlTargetAddress       type : InetAddress
object  : traceRouteCtlTargetAddressType   type : InetAddressType
EXOS Basic TrapstraceRouteTestCompleted
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.127

traceRouteTestFailed
## Description
Could not determine the path to a target.
Object ID
## 1.3.6.1.2.1.81.0.2
Trap    : traceRouteTestFailed
Objects : {  traceRouteCtlTargetAddressType, traceRouteCtlTargetAddress,
traceRouteResultsIpTgtAddrType, traceRouteResultsIpTgtAddr }
## OID     : "1.3.6.1.2.1.81.0.2"
object  : traceRouteResultsIpTgtAddr       type : InetAddress
object  : traceRouteResultsIpTgtAddrType   type : InetAddressType
object  : traceRouteCtlTargetAddress       type : InetAddress
object  : traceRouteCtlTargetAddressType   type : InetAddressType
traceRouteTestFailedEXOS Basic Traps
28ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

upmProfileEventExecution
## Description
This trap will be generated, when a profile is executed.
Object ID
## 1.3.6.1.4.1.1916.1.35.1.1
Trap    : upmProfileEventExecution
Objects : {  upmProfileName, upmExecutionId, upmEventType, upmExecutionStatus, upmPort,
upmProfileExecVars, upmTimerName }
## OID     : "1.3.6.1.4.1.1916.1.35.1.1"
object  : upmTimerName                     type : DisplayString
object  : upmProfileExecVars               type : DisplayString
object  : upmPort                          type : INTEGER
object  : upmExecutionStatus               type : INTEGER
object  : upmEventType                     type : INTEGER
object  : upmExecutionId                   type : Unsigned32
object  : upmProfileName                   type : DisplayString
EXOS Basic TrapsupmProfileEventExecution
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.129

BGP Traps
bgpM2BackwardTransition on page 31
bgpM2Established on page 32
The following topics are a catalog of the Border Gateway Protocol (BGP) trap messages in ExtremeXOS
## 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
30ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

bgpM2BackwardTransition
## Description
The BGPBackwardTransition Event is generated when the BGP FSM moves from a higher numbered
state to a lower numbered state.
Object ID
## 1.3.6.1.2.1.1000.1.0.2
Trap    : bgpM2BackwardTransition
Objects : {  bgpM2PeerLocalAddrType, bgpM2PeerLocalAddr, bgpM2PeerRemoteAddrType,
bgpM2PeerRemoteAddr, bgpM2PeerLastErrorReceived, bgpM2PeerLastErrorReceivedText,
bgpM2PeerState }
## OID     : "1.3.6.1.2.1.1000.1.0.2"
object  : bgpM2PeerLocalAddrType           type : InetAddressType
object  : bgpM2PeerLocalAddr               type : InetAddress
object  : bgpM2PeerRemoteAddrType          type : InetAddressType
object  : bgpM2PeerRemoteAddr              type : InetAddress
object  : bgpM2PeerLastErrorReceived       type : OctetString
object  : bgpM2PeerLastErrorReceivedText   type : SnmpAdminString
object  : bgpM2PeerState                   type : INTEGER
BGP TrapsbgpM2BackwardTransition
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.131

bgpM2Established
## Description
The BGP Established event is generated when the BGP FSM enters the ESTABLISHED state.
Object ID
## 1.3.6.1.2.1.1000.1.0.1
Trap    : bgpM2Established
Objects : {  bgpM2PeerLocalAddrType, bgpM2PeerLocalAddr, bgpM2PeerRemoteAddrType,
bgpM2PeerRemoteAddr, bgpM2PeerLastErrorReceived, bgpM2PeerState }
## OID     : "1.3.6.1.2.1.1000.1.0.1"
object  : bgpM2PeerLocalAddrType           type : InetAddressType
object  : bgpM2PeerLocalAddr               type : InetAddress
object  : bgpM2PeerRemoteAddrType          type : InetAddressType
object  : bgpM2PeerRemoteAddr              type : InetAddress
object  : bgpM2PeerLastErrorReceived       type : OctetString
object  : bgpM2PeerState                   type : INTEGER
bgpM2EstablishedBGP Traps
32ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

## Configuration Management Traps
cfgMgmtConfigChangeTrap on page 34
cfgMgmtConfigSaveTrap on page 35
The following topics are a catalog of the Configuration Management (CfgMgmt) trap messages in
ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.133

cfgMgmtConfigChangeTrap
## Description
This notification contain details of the last change configuration operation for the running configure.
Object ID
## 1.3.6.1.4.1.1916.1.42.10.0.2
Trap    : cfgMgmtConfigChangeTrap
Objects : {  extremeLastChangeConfigTime, extremeLastChangeConfigFileName,
extremeLastChangeConfigSource }
## OID     : "1.3.6.1.4.1.1916.1.42.10.0.2"
object  : extremeLastChangeConfigTime      type : DisplayString
object  : extremeLastChangeConfigFileName  type : DisplayString
object  : extremeLastChangeConfigSource    type : INTEGER
cfgMgmtConfigChangeTrapConfiguration Management Traps
34ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

cfgMgmtConfigSaveTrap
## Description
This notification indicates that the running configuration of the managed system has updated the
NVRAM storage of the current configuration.
Object ID
## 1.3.6.1.4.1.1916.1.42.10.0.1
Trap    : cfgMgmtConfigSaveTrap
Objects : {  extremeLastSaveConfigTime, extremeLastSaveConfigFileName,
extremeLastSaveConfigSource }
## OID     : "1.3.6.1.4.1.1916.1.42.10.0.1"
object  : extremeLastSaveConfigTime        type : DisplayString
object  : extremeLastSaveConfigFileName    type : DisplayString
object  : extremeLastSaveConfigSource      type : INTEGER
Configuration Management TrapscfgMgmtConfigSaveTrap
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.135

ERPS Traps
extremeErpsFailureTrap on page 37
extremeErpsStateChangeTrap on page 38
The following topics are a catalog of the Ethernet Ring Protection Switching (ERPS) trap messages in
ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
36ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeErpsFailureTrap
## Description
This trap is generated when there is any failure on a ring.
Object ID
## 1.3.6.1.4.1.1916.1.46.0.0.2
Trap    : extremeErpsFailureTrap
Objects : {  extremeErpsRingName, extremeErpsTypeOfFailure }
## OID     : "1.3.6.1.4.1.1916.1.46.0.0.2"
object  : extremeErpsRingName              type : DisplayString
object  : extremeErpsTypeOfFailure         type : DisplayString
ERPS TrapsextremeErpsFailureTrap
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.137

extremeErpsStateChangeTrap
## Description
This trap is generated on the following events:
•Local SF is received for the ring.
•Local Clear SF is received for the ring.
•Remote failure is detected on this ring.
•Remote failure is cleared on this ring.
•Force Switch is issued for a ring (ForcedSwitch).
•Manual Switch is issued for a ring (ManualSwitch).
Object ID
## 1.3.6.1.4.1.1916.1.46.0.0.1
Trap    : extremeErpsStateChangeTrap
Objects : {  extremeErpsRingName, extremeErpsRingSemState, extremeErpsRingNodeStatus }
## OID     : "1.3.6.1.4.1.1916.1.46.0.0.1"
object  : extremeErpsRingName              type : DisplayString
object  : extremeErpsRingSemState          type : INTEGER
object  : extremeErpsRingNodeStatus        type : Bits
extremeErpsStateChangeTrap
ERPS Traps
38ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

## Enterasys Traps
etsysCosFloodLimitExceededNotification on page 40
etsysCosIrlExceededNotification on page 41
etsysCosOrlExceededNotification on page 42
etsysCosUserIrlrsLimitExceededNotification on page 43
etsysCosUserOrlrsLimitExceededNotification on page 44
etsysEntitySfpSensorStateChng on page 45
etsysEntityTempSensorStateChng on page 46
etsysLinkFlapViolation on page 47
etsysMACLockingMACThreshold on page 48
etsysMACLockingMACViolation on page 49
etsysMultiAuthFailed on page 50
etsysMultiAuthMaxNumUsersReached on page 51
etsysMultiAuthModuleMaxNumUsersReached on page 52
etsysMultiAuthSuccess on page 53
etsysMultiAuthTerminated on page 54
The following topics are a catalog of the Enterasys (etsys) trap messages in ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1
## 39

etsysCosFloodLimitExceededNotification
## Description
This notification indicates an inbound flood limiter has been exceeded.
Object ID
## 1.3.6.1.4.1.5624.1.2.55.1.0.3
Trap    : etsysCosFloodLimitExceededNotification
Objects : {  ifName, etsysCosFloodCtrlViolation }
## OID     : "1.3.6.1.4.1.5624.1.2.55.1.0.3"
object  : ifName                           type : DisplayString
object  : etsysCosFloodCtrlViolation       type : TruthValue
etsysCosFloodLimitExceededNotificationEnterasys Traps
40ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

etsysCosIrlExceededNotification
## Description
This notification indicates an inbound limiter has been exceeded.
Object ID
## 1.3.6.1.4.1.5624.1.2.55.1.0.1
Trap    : etsysCosIrlExceededNotification
Objects : {  ifName, etsysCosIrlViolation }
## OID     : "1.3.6.1.4.1.5624.1.2.55.1.0.1"
object  : ifName                           type : DisplayString
object  : etsysCosIrlViolation             type : TruthValue
Enterasys TrapsetsysCosIrlExceededNotification
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.141

etsysCosOrlExceededNotification
## Description
This notification indicates an outbound limiter has been exceeded.
Object ID
## 1.3.6.1.4.1.5624.1.2.55.1.0.2
Trap    : etsysCosOrlExceededNotification
Objects : {  ifName, etsysCosOrlViolation }
## OID     : "1.3.6.1.4.1.5624.1.2.55.1.0.2"
object  : ifName                           type : DisplayString
object  : etsysCosOrlViolation             type : TruthValue
etsysCosOrlExceededNotificationEnterasys Traps
42ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

etsysCosUserIrlrsLimitExceededNotification
## Description
This notification indicates an inbound user rate limiter/shaper has been exceeded.
Object ID
## 1.3.6.1.4.1.5624.1.2.55.1.0.4
Trap    : etsysCosUserIrlrsLimitExceededNotification
Objects : {  ifName, etsysCosUserIrlrsViolation }
## OID     : "1.3.6.1.4.1.5624.1.2.55.1.0.4"
object  : ifName                           type : DisplayString
object  : etsysCosUserIrlrsViolation       type : TruthValue
Enterasys TrapsetsysCosUserIrlrsLimitExceededNotification
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.143

etsysCosUserOrlrsLimitExceededNotification
## Description
This notification indicates an outbound user rate limiter/shaper has been exceeded.
Object ID
## 1.3.6.1.4.1.5624.1.2.55.1.0.5
Trap    : etsysCosUserOrlrsLimitExceededNotification
Objects : {  ifName, etsysCosUserOrlrsViolation }
## OID     : "1.3.6.1.4.1.5624.1.2.55.1.0.5"
object  : ifName                           type : DisplayString
object  : etsysCosUserOrlrsViolation       type : TruthValue
etsysCosUserOrlrsLimitExceededNotificationEnterasys Traps
44ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

etsysEntitySfpSensorStateChng
## Description
An etsysEntitySfpSensorStateChng trap signifies that the SNMP entity, acting in an agent role, has
detected the transition of etsysEntitySfpSensorState from one enumerated state to another. It is
RECOMMENDED that devices implementing this trap optionally varbind the entPhysicalName and
entPhysicalDescr objects for this sensor.
Object ID
## 1.3.6.1.4.1.5624.1.2.85.1.0.2
Trap    : etsysEntitySfpSensorStateChng
Objects : {  etsysEntitySfpSensorState, entPhySensorOperStatus, entPhySensorScale,
entPhySensorPrecision, entPhySensorValue, entPhySensorUnitsDisplay }
## OID     : "1.3.6.1.4.1.5624.1.2.85.1.0.2"
object  : etsysEntitySfpSensorState        type : INTEGER
object  : entPhySensorOperStatus           type : EntitySensorStatus
object  : entPhySensorScale                type : EntitySensorDataScale
object  : entPhySensorPrecision            type : EntitySensorPrecision
object  : entPhySensorValue                type : EntitySensorValue
object  : entPhySensorUnitsDisplay         type : SnmpAdminString
## Enterasys Traps
etsysEntitySfpSensorStateChng
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.145

etsysEntityTempSensorStateChng
## Description
An etsysEntityTempSensorStateChng trap signifies that the SNMP entity, acting in an agent role, has
detected the transition of etsysEntityTempSensorState from one enumerated state to another. It is
RECOMMENDED that devices implementing this trap optionally varbind the entPhysicalName and
entPhysicalDescr objects for this sensor.
Object ID
## 1.3.6.1.4.1.5624.1.2.85.1.0.1
Trap    : etsysEntityTempSensorStateChng
Objects : {  etsysEntityTempSensorState, entPhySensorOperStatus, entPhySensorScale,
entPhySensorPrecision, entPhySensorValue, entPhySensorUnitsDisplay }
## OID     : "1.3.6.1.4.1.5624.1.2.85.1.0.1"
object  : etsysEntityTempSensorState       type : INTEGER
object  : entPhySensorOperStatus           type : EntitySensorStatus
object  : entPhySensorScale                type : EntitySensorDataScale
object  : entPhySensorPrecision            type : EntitySensorPrecision
object  : entPhySensorValue                type : EntitySensorValue
object  : entPhySensorUnitsDisplay         type : SnmpAdminString
etsysEntityTempSensorStateChng
## Enterasys Traps
46ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

etsysLinkFlapViolation
## Description
If the Link Flap feature is globally enabled and specifically enabled for this interface, then this trap is
sent when a link state transition is detected which accrues to a sum of transitions exceeding the value
etsysLinkFlapIntfCountThreshold over the time period etsysLinkFlapIntfTimeInterval.
Object ID
## 1.3.6.1.4.1.5624.1.2.52.1.0.1
Trap    : etsysLinkFlapViolation
Objects : {  ifName, etsysLinkFlapIntfOperStatus }
## OID     : "1.3.6.1.4.1.5624.1.2.52.1.0.1"
object  : ifName                           type : DisplayString
object  : etsysLinkFlapIntfOperStatus      type : INTEGER
Enterasys TrapsetsysLinkFlapViolation
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.147

etsysMACLockingMACThreshold
## Description
MAC database threshold notification. The device will send this notification when the MAC address
threshold configured in the etsysMACLockingFirstArrivalStationsAllocated object has been reached so
that the administrator can take appropriate action.
Object ID
## 1.3.6.1.4.1.5624.1.2.21.1.0.2
Trap    : etsysMACLockingMACThreshold
Objects : {  etsysMACLockingFirstArrivalStationsAllocated }
## OID     : "1.3.6.1.4.1.5624.1.2.21.1.0.2"
object  : etsysMACLockingFirstArrivalStationsAllocated type : Unsigned32
etsysMACLockingMACThresholdEnterasys Traps
48ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

etsysMACLockingMACViolation
## Description
If MAC Locking is globally enabled and specifically enabled for this port, then this trap is sent when a
packet is received with a source MAC that differs from all the currently locked MACs for the
portspecified in this instance of the notification.
Object ID
## 1.3.6.1.4.1.5624.1.2.21.1.0.1
Trap    : etsysMACLockingMACViolation
Objects : {  etsysMACLockingLastViolationAddress }
## OID     : "1.3.6.1.4.1.5624.1.2.21.1.0.1"
object  : etsysMACLockingLastViolationAddress type : MacAddress
Enterasys TrapsetsysMACLockingMACViolation
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.149

etsysMultiAuthFailed
## Description
An etsysMultiAuthFailed trap signifies that the SNMP entity, acting in an agent role, has identified a
station that attempted and subsequently failed to authenticate on one of its interfaces. The included
objects of etsysMultiAuthStationAddrType and etsysMultiAuthStationAddr uniquely identify the station
that attempted to authenticate. The interface that the station attempted to authenticate on is specified
by the ifIndex object, and the type of authentication attempted is specified by the
etsysMultiAuthSessionAgentType object. This trap will only be generated on interfaces that are in the
authOptional(3) or authRequired(4) state.
Object ID
## 1.3.6.1.4.1.5624.1.2.46.1.0.2
Trap    : etsysMultiAuthFailed
Objects : {  etsysMultiAuthStationAddrType, etsysMultiAuthStationAddr, ifIndex,
etsysMultiAuthSessionAgentType }
## OID     : "1.3.6.1.4.1.5624.1.2.46.1.0.2"
object  : etsysMultiAuthStationAddrType    type : StationAddressType
object  : etsysMultiAuthStationAddr        type : StationAddress
object  : ifIndex                          type : InterfaceIndex
object  : etsysMultiAuthSessionAgentType   type : EtsysMultiAuthTypes
etsysMultiAuthFailed
## Enterasys Traps
50ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

etsysMultiAuthMaxNumUsersReached
## Description
An etsysMultiAuthMaxNumUsersReached trap signifies that the SNMP entity, acting in an agent role,
has an interface where subsequent to a successful authentication, the number of current sessions on
the interface equals the maximum number of sessions allowed for that interface. The interface that the
maximum number of sessions has been reached is specified by the ifIndex object.
Object ID
## 1.3.6.1.4.1.5624.1.2.46.1.0.4
Trap    : etsysMultiAuthMaxNumUsersReached
Objects : {  ifIndex }
## OID     : "1.3.6.1.4.1.5624.1.2.46.1.0.4"
object  : ifIndex                          type : InterfaceIndex
Enterasys TrapsetsysMultiAuthMaxNumUsersReached
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.151

etsysMultiAuthModuleMaxNumUsersReached
## Description
An etsysMultiAuthModuleMaxNumUsersReached trap signifies that the SNMP entity, acting in an agent
role, has a module where subsequent to a successful authentication, the number of current sessions on
the module equals the maximum number of sessions allowed for that module. The module that the
maximum number of sessions has been reached is specified by the entPhysicalIndex object.
Object ID
## 1.3.6.1.4.1.5624.1.2.46.1.0.5
Trap    : etsysMultiAuthModuleMaxNumUsersReached
Objects : {  entPhysicalIndex }
## OID     : "1.3.6.1.4.1.5624.1.2.46.1.0.5"
object  : entPhysicalIndex                 type : PhysicalIndex
etsysMultiAuthModuleMaxNumUsersReachedEnterasys Traps
52ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

etsysMultiAuthSuccess
## Description
An etsysMultiAuthSuccess trap signifies that the SNMP entity, acting in an agent role, has successfully
authenticated a station on one of its interfaces. The included objects of etsysMultiAuthStationAddrType
and etsysMultiAuthStationAddr uniquely identify the station that has been authenticated. The interface
that the station was authenticated on is specified by the ifIndex object, and the type of authentication
used is to authenticate the station is specified by the etsysMultiAuthSessionAgentType object. This trap
will only be generated on interfaces that are in the authOptional(3) or authRequired(4) state.
Object ID
## 1.3.6.1.4.1.5624.1.2.46.1.0.1
Trap    : etsysMultiAuthSuccess
Objects : {  etsysMultiAuthStationAddrType, etsysMultiAuthStationAddr, ifIndex,
etsysMultiAuthSessionAgentType }
## OID     : "1.3.6.1.4.1.5624.1.2.46.1.0.1"
object  : etsysMultiAuthStationAddrType    type : StationAddressType
object  : etsysMultiAuthStationAddr        type : StationAddress
object  : ifIndex                          type : InterfaceIndex
object  : etsysMultiAuthSessionAgentType   type : EtsysMultiAuthTypes
## Enterasys Traps
etsysMultiAuthSuccess
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.153

etsysMultiAuthTerminated
## Description
An etsysMultiAuthTerminated trap signifies that the SNMP entity, acting in an agent role, has terminated
the authentication of a station on one of its interfaces. The included objects of
etsysMultiAuthStationAddrType and etsysMultiAuthStationAddr uniquely identify the station for which
authentication was terminated. The interface that the station was previously authenticated on is
specified by the ifIndex object, and the type of authentication that the station was terminated for is
specified by the etsysMultiAuthSessionAgentType object. This trap will only be generated on interfaces
that are in the authOptional(3) or authRequired(4) state.
Object ID
## 1.3.6.1.4.1.5624.1.2.46.1.0.3
Trap    : etsysMultiAuthTerminated
Objects : {  etsysMultiAuthStationAddrType, etsysMultiAuthStationAddr, ifIndex,
etsysMultiAuthSessionAgentType }
## OID     : "1.3.6.1.4.1.5624.1.2.46.1.0.3"
object  : etsysMultiAuthStationAddrType    type : StationAddressType
object  : etsysMultiAuthStationAddr        type : StationAddress
object  : ifIndex                          type : InterfaceIndex
object  : etsysMultiAuthSessionAgentType   type : EtsysMultiAuthTypes
etsysMultiAuthTerminated
## Enterasys Traps
54ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extreme Traps
extremeAutoProvisionStatus on page 58
extremeBfdSessDown on page 59
extremeBfdSessUp on page 60
extremeBgpM2PrefixMaxExceeded on page 61
extremeBgpM2PrefixReachedThreshold on page 62
extremeCfmGroupStatusDownUpAlarm on page 63
extremeClearflowMessage on page 64
extremeCpuUtilizationFallingTrap on page 65
extremeCpuUtilizationRisingTrap on page 66
extremeEapsConfigChange on page 67
extremeEapsFailTimerExpFlagClear on page 68
extremeEapsFailTimerExpFlagSet on page 69
extremeEapsLastStatusChangeTime on page 70
extremeEapsLinkDownRingComplete on page 71
extremeEapsPortStatusChange on page 72
extremeEapsRootBlockerStatusChange on page 73
extremeEapsSegmentTimerExpFlagClear on page 74
extremeEapsSegmentTimerExpFlagSet on page 75
extremeEapsSharedPortStateChange on page 76
extremeEapsStateChanged on page 77
extremeEdpNeighborAdded on page 78
extremeEdpNeighborRemoved on page 79
extremeElrpVlanLoopDetected on page 80
extremeEsrpDomainStateChange on page 81
extremeFanfailed on page 82
extremeFanOK on page 83
extremeGenericTrap on page 84
extremeGratuitousArpViolation on page 85
extremeHealthCheckFailed on page 86
extremeIdMgrMemLevelChange on page 87
extremeInvalidLoginAttempt on page 88
extremeIpSecurityAnomalyIcmpViolation on page 89
extremeIpSecurityAnomalyIpViolation on page 90
extremeIpSecurityAnomalyL4PortViolation on page 91
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1
## 55

extremeIpSecurityAnomalyTcpFlagViolation on page 92
extremeIpSecurityAnomalyTcpFragmentViolation on page 93
extremeIpSecurityViolation on page 94
extremeLacpAddPortToAggregator on page 95
extremeLacpDeletePortFromAggregator on page 96
extremeMacDetectedOnLockedPort on page 97
extremeMacLimitExceeded on page 98
extremeMACTrackingAdd on page 99
extremeMACTrackingDel on page 100
extremeMACTrackingMove on page 101
extremeMlagAltPathDown on page 102
extremeMlagAltPathUp on page 103
extremeMlagPeerDown on page 104
extremeMlagPeerUp on page 105
extremeMplsLdpSessionStatusChange on page 106
extremeMplsTunnelStatusChange on page 107
extremeModuleStateChanged on page 108
extremeMsmFailoverTrap on page 109
extremeNetloginAuthFailure on page 110
extremeNetloginUserLogin on page 111
extremeNetloginUserLogout on page 112
extremeOspfv3IfConfigError on page 113
extremeOspfv3IfStateChange on page 114
extremeOspfv3NbrRestartHelperStatusChange on page 115
extremeOspfv3NbrStateChange on page 116
extremeOspfv3NssaTranslatorStatusChange on page 117
extremeOspfv3VirtIfConfigError on page 118
extremeOspfv3VirtIfStateChange on page 119
extremeOspfv3VirtNbrRestartHelperStatusChange on page 120
extremeOspfv3VirtNbrStateChange on page 121
extremeOverheat on page 122
extremeOverheatNormal on page 123
extremePortMauRestrictionTrap on page 124
extremePowerSupplyFail on page 125
extremePowerSupplyGood on page 126
extremePsuPowerStatus on page 127
extremePwDeleted on page 128
extremePwLspAdded on page 129
extremePwLspDeleted on page 130
extremePwStatusChange on page 131
extremeRateLimitExceededAlarm on page 132
extremeRCSSHAuthFailed on page 133
extreme Traps
56ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeRCSSHSessionLogin on page 134
extremeRCSSHSessionLogout on page 135
extremeRCTelnetAuthFailed on page 136
extremeRCTelnetSessionLogin on page 137
extremeRCTelnetSessionLogout on page 138
extremeServiceLicenseExpiration on page 139
extremeStackingPortStatusChanged on page 140
extremeStackMemberOverheat on page 141
extremeStackMemberStatusChanged on page 142
extremeStpPortLoopProtectEventDetected on page 142
extremeStpEdgePortLoopDetected on page 142
extremeSwMonitorCpuUtilization on page 143
extremeSwMonitorCpuUtilizationNormal on page 144
extremeSystemPowerUsageNotification on page 145
extremeTrialLicenseExpiration on page 146
extremeUnauthorizedPortForMacDetected on page 147
extremeVMDetectResult on page 148
extremeVMMapped on page 149
extremeVMUnDetectResult on page 150
extremeVMUnMapped on page 151
extremeVMVPPInvalid on page 152
extremeVMVPPSyncFailed on page 153
extremeVplsStatusChange on page 154
The following topics are a catalog of the extreme trap messages in ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
extreme Traps
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.157

extremeAutoProvisionStatus
## Description
This trap will reports the auto provision result (success/failed). It contains the attributes it got from the
DHCP server.
Object ID
## 1.3.6.1.4.1.1916.1.40.3.0.1
Trap    : extremeAutoProvisionStatus
Objects : {  extremeAutoProvisionResult, extremeAutoProvisionIpAddress,
extremeAutoProvisionGateway, extremeAutoProvisionTFTPServer,
extremeAutoProvisionConfigFileName }
## OID     : "1.3.6.1.4.1.1916.1.40.3.0.1"
object  : extremeAutoProvisionConfigFileName type : DisplayString
object  : extremeAutoProvisionTFTPServer   type : IpAddress
object  : extremeAutoProvisionGateway      type : IpAddress
object  : extremeAutoProvisionIpAddress    type : IpAddress
object  : extremeAutoProvisionResult       type : INTEGER
extremeAutoProvisionStatusextreme Traps
58ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeBfdSessDown
## Description
This notification is generated when the extremeBfdSessState object for one or more contiguous entries
in extremeBfdSessTable are about to enter the down(2) or adminDown(1) states from some other state.
The included values of extremeBfdSessDiag MUST both be set equal to this new state (i.e: down(2) or
adminDown(1)). The two instances of extremeBfdSessDiag in this notification indicate the range of
indexes that are affected. Note that all the indexes of the two ends of the range can be derived from the
instance identifiers of these two objects. For cases where a contiguous range of sessions have
transitioned into the down(2) or adminDown(1) states at roughly the same time, the device SHOULD
issue a single notification for each range of contiguous indexes in an effort to minimize the emission of a
large number of notifications. If a notification has to be issued for just a single extremeBfdSessEntry,
then the instance identifier (and values) of the two extremeBfdSessDiag objects MUST be the identical.
Object ID
## 1.3.6.1.4.1.1916.1.43.2.0.2
Trap    : extremeBfdSessDown
Objects : {  extremeBfdSessDiag, extremeBfdSessOperMode }
## OID     : "1.3.6.1.4.1.1916.1.43.2.0.2"
object  : extremeBfdSessOperMode           type : ExtremeBfdSessOperModeTC
object  : extremeBfdSessDiag               type : ExtremeBfdDiagTC
extreme Traps
extremeBfdSessDown
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.159

extremeBfdSessUp
## Description
This notification is generated when the extremeBfdSessState object for one or more contiguous entries
in extremeBfdSessTable are about to enter the up(4) state from some other state. The included values
of extremeBfdSessDiag MUST both be set equal to this new state (i.e: up(4)). The two instances of
extremeBfdSessDiag in this notification indicate the range of indexes that are affected. Note that all the
indexes of the two ends of the range can be derived from the instance identifiers of these two objects.
For the cases where a contiguous range of sessions have transitioned into the up(4) state at roughly the
same time, the device SHOULD issue a single notification for each range of contiguous indexes in an
effort to minimize the emission of a large number of notifications. If a notification has to be issued for
just a single extremeBfdSessEntry, then the instance identifier (and values) of the two
extremeBfdSessDiag objects MUST be the identical.
Object ID
## 1.3.6.1.4.1.1916.1.43.2.0.1
Trap    : extremeBfdSessUp
Objects : {  extremeBfdSessDiag, extremeBfdSessOperMode }
## OID     : "1.3.6.1.4.1.1916.1.43.2.0.1"
object  : extremeBfdSessOperMode           type : ExtremeBfdSessOperModeTC
object  : extremeBfdSessDiag               type : ExtremeBfdDiagTC
extremeBfdSessUp
extreme Traps
60ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeBgpM2PrefixMaxExceeded
## Description
The extremeBgpPrefixMaxExceeded notification is generated when the number of prefixes received
over this peer session reaches the maximum configured limit.
Object ID
## 1.3.6.1.4.1.1916.4.8.0.2
Trap    : extremeBgpM2PrefixMaxExceeded
Objects : {  bgpM2PeerRemoteAddr, bgpM2PeerRemoteAddrType, bgpM2PeerLocalAddr,
bgpM2PeerLocalAddrType }
## OID     : "1.3.6.1.4.1.1916.4.8.0.2"
object  : bgpM2PeerRemoteAddr              type : InetAddress
object  : bgpM2PeerRemoteAddrType          type : InetAddressType
object  : bgpM2PeerLocalAddr               type : InetAddress
object  : bgpM2PeerLocalAddrType           type : InetAddressType
extreme TrapsextremeBgpM2PrefixMaxExceeded
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.161

extremeBgpM2PrefixReachedThreshold
## Description
The extremeBgpPrefixReachedThreshold notification is generated when the number of prefixes
received over this peer session reaches the threshold limit.
Object ID
## 1.3.6.1.4.1.1916.4.8.0.1
Trap    : extremeBgpM2PrefixReachedThreshold
Objects : {  bgpM2PeerRemoteAddr, bgpM2PeerRemoteAddrType, bgpM2PeerLocalAddr,
bgpM2PeerLocalAddrType }
## OID     : "1.3.6.1.4.1.1916.4.8.0.1"
object  : bgpM2PeerRemoteAddr              type : InetAddress
object  : bgpM2PeerRemoteAddrType          type : InetAddressType
object  : bgpM2PeerLocalAddr               type : InetAddress
object  : bgpM2PeerLocalAddrType           type : InetAddressType
extremeBgpM2PrefixReachedThresholdextreme Traps
62ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeCfmGroupStatusDownUpAlarm
## Description
A Group status is changed. A notification (DownUpAlarm) is sent to the management entity with the
OID of the Group that has detected the status change.
The management entity receiving the notification can identify the system from the network source
address of the notification, and can identify the Group reporting the status by the indices in the OID of
the extremeCfmGroupStatus variable in the notification:
dot1agCfmMdIndex
Also the index of the MEP's Maintenance Domain table entry (dot1agCfmMdTable).
dot1agCfmMaIndex
Also an index (with the MD table index) of the MEP's Maintenance Association network table entry
(dot1agCfmMaNetTable), and (with the MD table index and component ID) of the MEP's MA
component table entry (dot1agCfmMaCompTable).
dot1agCfmMepIdentifier
MEP Identifier and final index into the MEP table (dot1agCfmMepTable).
extremeCfmGroupIndex
Group Identifier and final index into the Group table (extremeCfmGroupTable).
Object ID
## 1.3.6.1.4.1.1916.1.47.0.1
Trap    : extremeCfmGroupStatusDownUpAlarm
Objects : {  extremeCfmGroupStatus }
## OID     : "1.3.6.1.4.1.1916.1.47.0.1"
object  : extremeCfmGroupStatus            type : ExtremeCfmGroupOperStatus
extreme Traps
extremeCfmGroupStatusDownUpAlarm
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.163

extremeClearflowMessage
## Description
CLEAR-Flow message trap.
Object ID
## 1.3.6.1.4.1.1916.1.30.0.0.1
Trap    : extremeClearflowMessage
Objects : {  extremeClearflowMsgId, extremeClearflowMsg, extremeClearflowPolicyName,
extremeClearflowRuleName, extremeClearflowRuleValue, extremeClearflowRuleThreshold,
extremeClearflowRuleInterval, extremeClearflowVlanName, extremeClearflowPortName }
## OID     : "1.3.6.1.4.1.1916.1.30.0.0.1"
object  : extremeClearflowPortName         type : DisplayString
object  : extremeClearflowVlanName         type : DisplayString
object  : extremeClearflowRuleInterval     type : Unsigned32
object  : extremeClearflowRuleThreshold    type : Counter64
object  : extremeClearflowRuleValue        type : Counter64
object  : extremeClearflowRuleName         type : DisplayString
object  : extremeClearflowPolicyName       type : DisplayString
object  : extremeClearflowMsg              type : DisplayString
object  : extremeClearflowMsgId            type : Unsigned32
extremeClearflowMessage
extreme Traps
64ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeCpuUtilizationFallingTrap
## Description
CPU Utilization Falling Trap is generated when the extremeCpuAggregateUtilization falls below 80% of
the extremeCpuUtilRisingThreshold.
This trap is supported only in ExtremeWare.
Object ID
## 1.3.6.1.4.1.1916.4.1.0.3
Trap    : extremeCpuUtilizationFallingTrap
Objects : {  extremeCpuTaskUtilPair, extremeCpuAggregateUtilization,
extremeCpuUtilRisingThreshold }
## OID     : "1.3.6.1.4.1.1916.4.1.0.3"
object  : extremeCpuUtilRisingThreshold    type : INTEGER
object  : extremeCpuAggregateUtilization   type : Integer32
object  : extremeCpuTaskUtilPair           type : DisplayString
extreme TrapsextremeCpuUtilizationFallingTrap
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.165

extremeCpuUtilizationRisingTrap
## Description
CPU Utilizations Rising trap generated when extremeCpuUtilRisingThreshold is touched/crossed.
This trap is supported only in ExtremeWare.
Object ID
## 1.3.6.1.4.1.1916.4.1.0.2
Trap    : extremeCpuUtilizationRisingTrap
Objects : {  extremeCpuTaskUtilPair, extremeCpuAggregateUtilization,
extremeCpuUtilRisingThreshold }
## OID     : "1.3.6.1.4.1.1916.4.1.0.2"
object  : extremeCpuUtilRisingThreshold    type : INTEGER
object  : extremeCpuAggregateUtilization   type : Integer32
object  : extremeCpuTaskUtilPair           type : DisplayString
extremeCpuUtilizationRisingTrapextreme Traps
66ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeEapsConfigChange
## Description
The extremeEapsConfigChange notification is generated when the EAPS configuration has changed. It
is sent 30 seconds after the first change is made to limit the number of traps sent.
Object ID
## 1.3.6.1.4.1.1916.4.7.0.6
Trap    : extremeEapsConfigChange
Objects : {  extremeEapsLastConfigurationChange }
## OID     : "1.3.6.1.4.1.1916.4.7.0.6"
object  : extremeEapsLastConfigurationChange type : Unsigned32
extreme TrapsextremeEapsConfigChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.167

extremeEapsFailTimerExpFlagClear
## Description
The extremeEapsFailTimerExpFlagClear notification is generated when the EAPS domain's Fail timer
expired flag is cleared.
Object ID
## 1.3.6.1.4.1.1916.4.7.0.3
Trap    : extremeEapsFailTimerExpFlagClear
Objects : {  extremeEapsName, extremeEapsMode, extremeEapsPrevState, extremeEapsState,
extremeEapsFailedFlag, extremeEapsPrimaryStatus, extremeEapsSecondaryStatus }
## OID     : "1.3.6.1.4.1.1916.4.7.0.3"
object  : extremeEapsSecondaryStatus       type : EapsDomainPortStatus
object  : extremeEapsPrimaryStatus         type : EapsDomainPortStatus
object  : extremeEapsFailedFlag            type : TruthValue
object  : extremeEapsState                 type : EapsDomainState
object  : extremeEapsPrevState             type : EapsDomainState
object  : extremeEapsMode                  type : EapsDomainMode
object  : extremeEapsName                  type : DisplayString
extremeEapsFailTimerExpFlagClearextreme Traps
68ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeEapsFailTimerExpFlagSet
## Description
The extremeEapsFailTimerExpFlagSet notification is generated when the EAPS domain's fail timer
expires for the first time, while its state is not in Fail state.
Object ID
## 1.3.6.1.4.1.1916.4.7.0.2
Trap    : extremeEapsFailTimerExpFlagSet
Objects : {  extremeEapsName, extremeEapsMode, extremeEapsPrevState, extremeEapsState }
## OID     : "1.3.6.1.4.1.1916.4.7.0.2"
object  : extremeEapsState                 type : EapsDomainState
object  : extremeEapsPrevState             type : EapsDomainState
object  : extremeEapsMode                  type : EapsDomainMode
object  : extremeEapsName                  type : DisplayString
extreme TrapsextremeEapsFailTimerExpFlagSet
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.169

extremeEapsLastStatusChangeTime
## Description
The extremeEapsLastStatusChangeTime notification is generated 10 seconds after a status change
occurs. Within the 10 second period all status changes cause extremeEapsLastStatusChange variable to
be updated. Ten seconds after the first change, this trap is sent. This is to ensure a management station
is notified that a change occured, in case the regular traps are dropped due to be being sent while the
network is converging.
Object ID
## 1.3.6.1.4.1.1916.4.7.0.7
Trap    : extremeEapsLastStatusChangeTime
Objects : {  extremeEapsLastStatusChange, extremeEapsStatusTrapCount }
## OID     : "1.3.6.1.4.1.1916.4.7.0.7"
object  : extremeEapsStatusTrapCount       type : Counter32
object  : extremeEapsLastStatusChange      type : Unsigned32
extremeEapsLastStatusChangeTimeextreme Traps
70ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeEapsLinkDownRingComplete
## Description
If a Transit is in Link-Down state, and it receives a Health-Check-Pdu from the primary indicating the
ring is complete, it means there is some problem with the transit switch that has issued this trap
message.
Object ID
## 1.3.6.1.4.1.1916.4.7.0.4
Trap    : extremeEapsLinkDownRingComplete
Objects : {  extremeEapsName, extremeEapsMode, extremeEapsPrevState, extremeEapsState,
extremeEapsFailedFlag, extremeEapsPrimaryStatus, extremeEapsSecondaryStatus }
## OID     : "1.3.6.1.4.1.1916.4.7.0.4"
object  : extremeEapsSecondaryStatus       type : EapsDomainPortStatus
object  : extremeEapsPrimaryStatus         type : EapsDomainPortStatus
object  : extremeEapsFailedFlag            type : TruthValue
object  : extremeEapsState                 type : EapsDomainState
object  : extremeEapsPrevState             type : EapsDomainState
object  : extremeEapsMode                  type : EapsDomainMode
object  : extremeEapsName                  type : DisplayString
extreme Traps
extremeEapsLinkDownRingComplete
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.171

extremeEapsPortStatusChange
## Description
The extremeEapsPortStatusChange notification is generated when an EAPS primary or secondary port
changes state.
Object ID
## 1.3.6.1.4.1.1916.4.7.0.5
Trap    : extremeEapsPortStatusChange
Objects : {  extremeEapsName, extremeEapsPrimaryStatus, extremeEapsSecondaryStatus,
extremeEapsLastStatusChange }
## OID     : "1.3.6.1.4.1.1916.4.7.0.5"
object  : extremeEapsLastStatusChange      type : Unsigned32
object  : extremeEapsSecondaryStatus       type : EapsDomainPortStatus
object  : extremeEapsPrimaryStatus         type : EapsDomainPortStatus
object  : extremeEapsName                  type : DisplayString
extremeEapsPortStatusChangeextreme Traps
72ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeEapsRootBlockerStatusChange
## Description
The extremeEapsRootBlockerStatusChange notification is generated when each switch detects a new
rootblocker ID on the networks.
Object ID
## 1.3.6.1.4.1.1916.4.9.0.4
Trap    : extremeEapsRootBlockerStatusChange
Objects : {  extremeEapsSharedPortIfIndex, extremeEapsSharedPortRootBlockerStatus,
extremeEapsSharedPortRootBlockerId, extremeEapsLastStatusChange }
## OID     : "1.3.6.1.4.1.1916.4.9.0.4"
object  : extremeEapsLastStatusChange            type : Unsigned32
object  : extremeEapsSharedPortRootBlockerId     type : INTEGER
object  : extremeEapsSharedPortRootBlockerStatus type : EapsSharedPortRootBlockerStatus
object  : extremeEapsSharedPortIfIndex           type : EapsRingPort
extreme TrapsextremeEapsRootBlockerStatusChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.173

extremeEapsSegmentTimerExpFlagClear
## Description
The extremeEapsSegmentTimerExpFlagClear notification is generated when the EAPS domain's
Segment Fail timer expired flag is cleared.
Object ID
## 1.3.6.1.4.1.1916.4.9.0.2
Trap    : extremeEapsSegmentTimerExpFlagClear
Objects : {  extremeSegmentPort, extremeSharedPort }
## OID     : "1.3.6.1.4.1.1916.4.9.0.2"
object  : extremeSharedPort                type : EapsRingPort
object  : extremeSegmentPort               type : EapsRingPort
extremeEapsSegmentTimerExpFlagClearextreme Traps
74ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeEapsSegmentTimerExpFlagSet
## Description
The extremeEapsFailTimerExpFlagSet notification is generated when the EAPS domain's segment timer
expires for the first time.
Object ID
## 1.3.6.1.4.1.1916.4.9.0.1
Trap    : extremeEapsSegmentTimerExpFlagSet
Objects : {  extremeSegmentPort, extremeSharedPort }
## OID     : "1.3.6.1.4.1.1916.4.9.0.1"
object  : extremeSharedPort                type : EapsRingPort
object  : extremeSegmentPort               type : EapsRingPort
extreme TrapsextremeEapsSegmentTimerExpFlagSet
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.175

extremeEapsSharedPortStateChange
## Description
The extremeEapsSharedPortStateChange notification is generate when the EAPS shared port state
changes.
Object ID
## 1.3.6.1.4.1.1916.4.9.0.3
Trap    : extremeEapsSharedPortStateChange
Objects : {  extremeEapsSharedPortIfIndex, extremeEapsSharedPortLinkId,
extremeEapsSharedPortState, extremeEapsSharedPortNbrStatus,
extremeEapsSharedPortRootBlockerStatus, extremeEapsLastStatusChange }
## OID     : "1.3.6.1.4.1.1916.4.9.0.3"
object  : extremeEapsLastStatusChange      type : Unsigned32
object  : extremeEapsSharedPortRootBlockerStatus type : EapsSharedPortRootBlockerStatus
object  : extremeEapsSharedPortNbrStatus   type : EapsSharedPortNeighborStatus
object  : extremeEapsSharedPortState       type : EapsSharedPortState
object  : extremeEapsSharedPortLinkId      type : INTEGER
object  : extremeEapsSharedPortIfIndex     type : EapsRingPort
extremeEapsSharedPortStateChangeextreme Traps
76ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeEapsStateChanged
## Description
The extremeEapsStateChange notification is generated when the EAPS domain has a state change.
Object ID
## 1.3.6.1.4.1.1916.4.7.0.1
Trap    : extremeEapsStateChange
Objects : {  extremeEapsName, extremeEapsMode, extremeEapsPrevState, extremeEapsState,
extremeEapsFailedFlag, extremeEapsPrimaryStatus, extremeEapsSecondaryStatus }
## OID     : "1.3.6.1.4.1.1916.4.7.0.1"
object  : extremeEapsSecondaryStatus       type : EapsDomainPortStatus
object  : extremeEapsPrimaryStatus         type : EapsDomainPortStatus
object  : extremeEapsFailedFlag            type : TruthValue
object  : extremeEapsState                 type : EapsDomainState
object  : extremeEapsPrevState             type : EapsDomainState
object  : extremeEapsMode                  type : EapsDomainMode
object  : extremeEapsName                  type : DisplayString
extreme TrapsextremeEapsStateChanged
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.177

extremeEdpNeighborAdded
## Description
This node discovers a new neighbor through Extreme Discovery Protocol.
Object ID
## 1.3.6.1.4.1.1916.0.20
Trap    : extremeEdpNeighborAdded
Objects : {  sysUpTime, extremeEdpPortIfIndex, extremeEdpNeighborId, extremeEdpEntryAge,
ifAlias, ifDescr }
## OID     : "1.3.6.1.4.1.1916.0.20"
object  : ifDescr                          type : DisplayString
object  : ifAlias                          type : DisplayString
object  : extremeEdpEntryAge               type : Integer32
object  : extremeEdpNeighborId             type : ExtremeDeviceId
object  : extremeEdpPortIfIndex            type : INTEGER
object  : sysUpTime                        type : TimeTicks
extremeEdpNeighborAddedextreme Traps
78ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeEdpNeighborRemoved
## Description
No EDP updates are received from this neighbor within the configured timeout period and this neighbor
entry is aged out by the device.
Object ID
## 1.3.6.1.4.1.1916.0.21
Trap    : extremeEdpNeighborRemoved
Objects : {  sysUpTime, extremeEdpPortIfIndex, extremeEdpNeighborId, extremeEdpEntryAge,
ifAlias, ifDescr }
## OID     : "1.3.6.1.4.1.1916.0.21"
object  : ifDescr                          type : DisplayString
object  : ifAlias                          type : DisplayString
object  : extremeEdpEntryAge               type : Integer32
object  : extremeEdpNeighborId             type : ExtremeDeviceId
object  : extremeEdpPortIfIndex            type : INTEGER
object  : sysUpTime                        type : TimeTicks
extreme TrapsextremeEdpNeighborRemoved
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.179

extremeElrpVlanLoopDetected
## Description
The extremeElrpVlanLoopDetected notification is generated when the ELRP client detects a loop in the
## VLAN.
Object ID
## 1.3.6.1.4.1.1916.4.6.0.1
Trap    : extremeElrpVlanLoopDetected
Objects : {  extremeVlanIfDescr }
## OID     : "1.3.6.1.4.1.1916.4.6.0.1"
object  : extremeVlanIfDescr               type : DisplayString
extremeElrpVlanLoopDetectedextreme Traps
80ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeEsrpDomainStateChange
## Description
Signifies Esrp state change.
Object ID
## 1.3.6.1.4.1.1916.1.12.7.0.1
Trap    : extremeEsrpDomainStateChange
Objects : {  extremeEsrpDmnName, extremeEsrpDmnGroup, extremeEsrpDmnState,
extremeEsrpDmnNetAddress, extremeEsrpDmnMasterMacAddress, extremeEsrpDmnActivePorts,
extremeEsrpDmnInternalActivePorts, extremeEsrpDmnTrackedActivePorts,
extremeEsrpDmnTrackedIpRoutes, extremeEsrpDmnTrackedPings,
extremeEsrpDmnActivePortWeight, extremeEsrpDmnTrackedActivePortWeight }
## OID     : "1.3.6.1.4.1.1916.1.12.7.0.1"
object  : extremeEsrpDmnTrackedActivePortWeight type : INTEGER
object  : extremeEsrpDmnActivePortWeight    type : INTEGER
object  : extremeEsrpDmnTrackedPings        type : INTEGER
object  : extremeEsrpDmnTrackedIpRoutes     type : INTEGER
object  : extremeEsrpDmnTrackedActivePorts  type : INTEGER
object  : extremeEsrpDmnInternalActivePorts type : INTEGER
object  : extremeEsrpDmnActivePorts         type : INTEGER
object  : extremeEsrpDmnMasterMacAddress    type : MacAddress
object  : extremeEsrpDmnNetAddress          type : IpAddress
object  : extremeEsrpDmnState               type : INTEGER
object  : extremeEsrpDmnGroup               type : INTEGER
object  : extremeEsrpDmnName                type : DisplayString
extreme Traps
extremeEsrpDomainStateChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.181

extremeFanfailed
## Description
A fan failed trap indicates one or more of the cooling fans inside the device has failed. A fanOK trap will
be sent once the fan has attained normal operation.
Object ID
## 1.3.6.1.4.1.1916.0.7
Trap    : extremeFanfailed
Objects : {  sysUpTime, sysDescr, extremeFanNumber }
## OID     : "1.3.6.1.4.1.1916.0.7"
object  : extremeFanNumber                 type : Integer32
object  : sysDescr                         type : DisplayString
object  : sysUpTime                        type : TimeTicks
extremeFanfailedextreme Traps
82ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeFanOK
## Description
A fan has transitioned out of a failure state and is now operating correctly.
Object ID
## 1.3.6.1.4.1.1916.0.8
Trap    : extremeFanOK
Objects : {  sysUpTime, sysDescr, extremeFanNumber }
## OID     : "1.3.6.1.4.1.1916.0.8"
object  : extremeFanNumber                 type : Integer32
object  : sysDescr                         type : DisplayString
object  : sysUpTime                        type : TimeTicks
extreme TrapsextremeFanOK
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.183

extremeGenericTrap
## Description
Some event took place in the system.
Object ID
## 1.3.6.1.4.1.1916.1.1.6.0.2
Trap    : extremeGenericTrap
Objects : {  severity, eventName, message }
## OID     : "1.3.6.1.4.1.1916.1.1.6.0.2"
object  : message                          type : DisplayString
object  : eventName                        type : DisplayString
object  : severity                         type : INTEGER
extremeGenericTrapextreme Traps
84ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeGratuitousArpViolation
## Description
This trap will be generated on a valn for which gratuitous ARP protection has been configured, when a
gratuitous ARP does not match the internal static or secured IP<->MAC binding.
Object ID
## 1.3.6.1.4.1.1916.4.3.0.7
Trap    : extremeGratuitousArpViolation
Objects : {  extremeArpSecurityVlanIfIndex, extremeArpSecurityVlanDescr,
extremeArpSecurityPortIfIndex, extremeArpSecurityIpAddr, extremeArpSecurityMacAddress }
## OID     : "1.3.6.1.4.1.1916.4.3.0.7"
object  : extremeArpSecurityMacAddress     type : MacAddress
object  : extremeArpSecurityIpAddr         type : IpAddress
object  : extremeArpSecurityPortIfIndex    type : Integer32
object  : extremeArpSecurityVlanDescr      type : DisplayString
object  : extremeArpSecurityVlanIfIndex    type : Integer32
extreme TrapsextremeGratuitousArpViolation
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.185

extremeHealthCheckFailed
## Description
CPU HealthCheck has failed.
Object ID
## 1.3.6.1.4.1.1916.4.1.0.1
Trap    : extremeHealthCheckFailed
Objects : {  sysDescr, extremeSlotNumber, extremeHealthCheckErrorType,
extremeHealthCheckAction, extremeHealthCheckMaxRetries }
## OID     : "1.3.6.1.4.1.1916.4.1.0.1"
object  : extremeHealthCheckMaxRetries     type : Integer32
object  : extremeHealthCheckAction         type : INTEGER
object  : extremeHealthCheckErrorType      type : INTEGER
object  : extremeSlotNumber                type : Integer32
object  : sysDescr                         type : DisplayString
extremeHealthCheckFailedextreme Traps
86ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeIdMgrMemLevelChange
## Description
If Identity Management feature is enabled, this trap will be generated when the memory usage level
changes.
Object ID
## 1.3.6.1.4.1.1916.1.36.1.0.1
Trap    : extremeIdMgrMemLevelChange
Objects : {  extremeIdMgrTrapSeverity, extremeIdMgrMemUsageLevel, extremeIdMgrMemUsage,
extremeIdMgrMemMaxSize, extremeIdMgrEffectiveStaleAgingTime }
## OID     : "1.3.6.1.4.1.1916.1.36.1.0.1"
object  : extremeIdMgrEffectiveStaleAgingTime type : Integer32
object  : extremeIdMgrMemMaxSize           type : Integer32
object  : extremeIdMgrMemUsage             type : Integer32
object  : extremeIdMgrMemUsageLevel        type : INTEGER
object  : extremeIdMgrTrapSeverity         type : INTEGER
extreme TrapsextremeIdMgrMemLevelChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.187

extremeInvalidLoginAttempt
## Description
A user attempted to login to console or by telnet but was refused access due to incorrect username or
password.
Object ID
## 1.3.6.1.4.1.1916.0.9
Trap    : extremeInvalidLoginAttempt
Objects : {  sysUpTime, sysDescr }
## OID     : "1.3.6.1.4.1.1916.0.9"
object  : sysDescr                         type : DisplayString
object  : sysUpTime                        type : TimeTicks
extremeInvalidLoginAttemptextreme Traps
88ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeIpSecurityAnomalyIcmpViolation
## Description
For ports on which the protocol anomaly protection ICMP features has been enabled, this trap will be
generated when an ICMP packet received on that port if:
-    the size of ICMP (IP payload) is large thant pre-configured value; or
-   it is a fragmented IP/ICMP packet (IP offset != 0).
Object ID
## 1.3.6.1.4.1.1916.1.34.2.0.5
Trap    : extremeIpSecurityAnomalyIcmpViolation
Objects : {  esAnomalyPortIfIndex, esAnomalyVlanIfIndex, esAnomalyVlanDescr,
esAnomalySrcMacAddress, esAnomalyDestMacAddress, esAnomalyVlanTag,
esAnomalySrcIpAddrType, esAnomalySrcIpAddr, esAnomalyDestIpAddrType, esAnomalyDestIpAddr,
esAnomalyIcmpReason }
## OID     : "1.3.6.1.4.1.1916.1.34.2.0.5"
object  : esAnomalyIcmpReason              type : IcmpAnomalyReason
object  : esAnomalyDestIpAddr              type : InetAddress
object  : esAnomalyDestIpAddrType          type : InetAddressType
object  : esAnomalySrcIpAddr               type : InetAddress
object  : esAnomalySrcIpAddrType           type : InetAddressType
object  : esAnomalyVlanTag                 type : VlanTag
object  : esAnomalyDestMacAddress          type : MacAddress
object  : esAnomalySrcMacAddress           type : MacAddress
object  : esAnomalyVlanDescr               type : DisplayString
object  : esAnomalyVlanIfIndex             type : Integer32
object  : esAnomalyPortIfIndex             type : Integer32
extreme Traps
extremeIpSecurityAnomalyIcmpViolation
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.189

extremeIpSecurityAnomalyIpViolation
## Description
For ports on which the protocol anomaly protection IP features has been enabled, this trap will be
generated when a packet received on that port if the packet's source IP == destination IP.
Object ID
## 1.3.6.1.4.1.1916.1.34.2.0.1
Trap    : extremeIpSecurityAnomalyIpViolation
Objects : {  esAnomalyPortIfIndex, esAnomalyVlanIfIndex, esAnomalyVlanDescr,
esAnomalySrcMacAddress, esAnomalyDestMacAddress, esAnomalyVlanTag,
esAnomalySrcIpAddrType, esAnomalySrcIpAddr, esAnomalyDestIpAddrType, esAnomalyDestIpAddr,
esAnomalyIpProto }
## OID     : "1.3.6.1.4.1.1916.1.34.2.0.1"
object  : esAnomalyIpProto                 type : IpProtocol
object  : esAnomalyDestIpAddr              type : InetAddress
object  : esAnomalyDestIpAddrType          type : InetAddressType
object  : esAnomalySrcIpAddr               type : InetAddress
object  : esAnomalySrcIpAddrType           type : InetAddressType
object  : esAnomalyVlanTag                 type : VlanTag
object  : esAnomalyDestMacAddress          type : MacAddress
object  : esAnomalySrcMacAddress           type : MacAddress
object  : esAnomalyVlanDescr               type : DisplayString
object  : esAnomalyVlanIfIndex             type : Integer32
object  : esAnomalyPortIfIndex             type : Integer32
extremeIpSecurityAnomalyIpViolation
extreme Traps
90ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeIpSecurityAnomalyL4PortViolation
## Description
For ports on which the protocol anomaly protection L4port features has been enabled, this trap will be
generated when a packet received on that port if:
-    the packet is a TCP or UDP packet.
-   its source L4 port == destination port
Object ID
## 1.3.6.1.4.1.1916.1.34.2.0.2
Trap    : extremeIpSecurityAnomalyL4PortViolation
Objects : {  esAnomalyPortIfIndex, esAnomalyVlanIfIndex, esAnomalyVlanDescr,
esAnomalySrcMacAddress, esAnomalyDestMacAddress, esAnomalyVlanTag,
esAnomalySrcIpAddrType, esAnomalySrcIpAddr, esAnomalyDestIpAddrType, esAnomalyDestIpAddr,
esAnomalyIpProto, esAnomalySrcL4Port, esAnomalyDestL4Port }
## OID     : "1.3.6.1.4.1.1916.1.34.2.0.2"
object  : esAnomalyDestL4Port              type : InetPortNumber
object  : esAnomalySrcL4Port               type : InetPortNumber
object  : esAnomalyIpProto                 type : IpProtocol
object  : esAnomalyDestIpAddr              type : InetAddress
object  : esAnomalyDestIpAddrType          type : InetAddressType
object  : esAnomalySrcIpAddr               type : InetAddress
object  : esAnomalySrcIpAddrType           type : InetAddressType
object  : esAnomalyVlanTag                 type : VlanTag
object  : esAnomalyDestMacAddress          type : MacAddress
object  : esAnomalySrcMacAddress           type : MacAddress
object  : esAnomalyVlanDescr               type : DisplayString
object  : esAnomalyVlanIfIndex             type : Integer32
object  : esAnomalyPortIfIndex             type : Integer32
extreme Traps
extremeIpSecurityAnomalyL4PortViolation
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.191

extremeIpSecurityAnomalyTcpFlagViolation
## Description
For ports on which the protocol anomaly protection TCP flags features has been enabled, this trap will
be generated when a TCP packet received on that port if:
-    (TCP flag SYN is set) and (its TCP source port < 1024); or
-   (TCP flag == 0) and (TCP seq # == 0); or
-   (TCP flag FIN/URG/PSH bits sre set) and (TCP seq # == 0); or
-   Both TCP iflag SYN and FIN are set.
Object ID
## 1.3.6.1.4.1.1916.1.34.2.0.3
Trap    : extremeIpSecurityAnomalyTcpFlagViolation
Objects : {  esAnomalyPortIfIndex, esAnomalyVlanIfIndex, esAnomalyVlanDescr,
esAnomalySrcMacAddress, esAnomalyDestMacAddress, esAnomalyVlanTag,
esAnomalySrcIpAddrType, esAnomalySrcIpAddr, esAnomalyDestIpAddrType, esAnomalyDestIpAddr,
esAnomalySrcL4Port, esAnomalyDestL4Port, esAnomalyTcpFlagReason, esAnomalyTcpFlag,
esAnomalyTcpSeq }
## OID     : "1.3.6.1.4.1.1916.1.34.2.0.3"
object  : esAnomalyTcpSeq                  type : Integer32
object  : esAnomalyTcpFlag                 type : HexOctet
object  : esAnomalyTcpFlagReason           type : TcpFlagAnomalyReason
object  : esAnomalyDestL4Port              type : InetPortNumber
object  : esAnomalySrcL4Port               type : InetPortNumber
object  : esAnomalyDestIpAddr              type : InetAddress
object  : esAnomalyDestIpAddrType          type : InetAddressType
object  : esAnomalySrcIpAddr               type : InetAddress
object  : esAnomalySrcIpAddrType           type : InetAddressType
object  : esAnomalyVlanTag                 type : VlanTag
object  : esAnomalyDestMacAddress          type : MacAddress
object  : esAnomalySrcMacAddress           type : MacAddress
object  : esAnomalyVlanDescr               type : DisplayString
object  : esAnomalyVlanIfIndex             type : Integer32
object  : esAnomalyPortIfIndex             type : Integer32
extremeIpSecurityAnomalyTcpFlagViolation
extreme Traps
92ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeIpSecurityAnomalyTcpFragmentViolation
## Description
For ports on which the protocol anomaly protection TCP fragment features has been enabled, this trap
will be generated when a packet received on that port if:
-    the packet is a TCP, and its size of the TCP header is less than pre-configured value; or
-   the packet is a TCP and it is a IP fragmented packet (IP offset != 0).
Object ID
## 1.3.6.1.4.1.1916.1.34.2.0.4
Trap    : extremeIpSecurityAnomalyTcpFragmentViolation
Objects : {  esAnomalyPortIfIndex, esAnomalyVlanIfIndex, esAnomalyVlanDescr,
esAnomalySrcMacAddress, esAnomalyDestMacAddress, esAnomalyVlanTag,
esAnomalySrcIpAddrType, esAnomalySrcIpAddr, esAnomalyDestIpAddrType, esAnomalyDestIpAddr,
esAnomalyTcpFragmentReason, esAnomalyTcpHdrSize }
## OID     : "1.3.6.1.4.1.1916.1.34.2.0.4"
object  : esAnomalyTcpHdrSize              type : Integer32
object  : esAnomalyTcpFragmentReason       type : TcpFragmentAnomalyReason
object  : esAnomalyDestIpAddr              type : InetAddress
object  : esAnomalyDestIpAddrType          type : InetAddressType
object  : esAnomalySrcIpAddr               type : InetAddress
object  : esAnomalySrcIpAddrType           type : InetAddressType
object  : esAnomalyVlanTag                 type : VlanTag
object  : esAnomalyDestMacAddress          type : MacAddress
object  : esAnomalySrcMacAddress           type : MacAddress
object  : esAnomalyVlanDescr               type : DisplayString
object  : esAnomalyVlanIfIndex             type : Integer32
object  : esAnomalyPortIfIndex             type : Integer32
extreme Traps
extremeIpSecurityAnomalyTcpFragmentViolation
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.193

extremeIpSecurityViolation
## Description
For VLANs/ports on which one or more of the IP Security features have been enabled, this trap will be
generated when a packet received on that VLAN/port is in violation of the configured IP Security
protections.
Object ID
## 1.3.6.1.4.1.1916.1.34.1.0.1
Trap    : extremeIpSecurityViolation
Objects : {  extremeIpSecurityVlanIfIndex, extremeIpSecurityVlanDescr,
extremeIpSecurityPortIfIndex, extremeIpSecurityIpAddr, extremeIpSecurityMacAddress,
extremeIpSecurityViolationType }
## OID     : "1.3.6.1.4.1.1916.1.34.1.0.1"
object  : extremeIpSecurityViolationType   type : INTEGER
object  : extremeIpSecurityMacAddress      type : MacAddress
object  : extremeIpSecurityIpAddr          type : IpAddress
object  : extremeIpSecurityPortIfIndex     type : Integer32
object  : extremeIpSecurityVlanDescr       type : DisplayString
object  : extremeIpSecurityVlanIfIndex     type : Integer32
extremeIpSecurityViolation
extreme Traps
94ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeLacpAddPortToAggregator
## Description
This Notification indicates when a LACP member-port has been added to the Aggregator.
Object ID
## 1.3.6.1.4.1.1916.4.13.0.1
Trap    : extremeLacpAddPortToAggregator
Objects : {  extremeLacpGroup, extremeLacpMemberPort }
## OID     : "1.3.6.1.4.1.1916.4.13.0.1"
object  : extremeLacpMemberPort            type : LacpMemberPort
object  : extremeLacpGroup                 type : LacpGroupId
extreme TrapsextremeLacpAddPortToAggregator
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.195

extremeLacpDeletePortFromAggregator
## Description
This Notification indicates when a LACP member-port has been deleted from the Aggregator.
Object ID
## 1.3.6.1.4.1.1916.4.13.0.2
Trap    : extremeLacpDeletePortFromAggregator
Objects : {  extremeLacpGroup, extremeLacpMemberPort }
## OID     : "1.3.6.1.4.1.1916.4.13.0.2"
object  : extremeLacpMemberPort            type : LacpMemberPort
object  : extremeLacpGroup                 type : LacpGroupId
extremeLacpDeletePortFromAggregatorextreme Traps
96ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeMacDetectedOnLockedPort
## Description
This trap will be generated on a port for which lock-learning has been configured, when a new MAC
address is learnt on that port.
Object ID
## 1.3.6.1.4.1.1916.4.3.0.3
Trap    : extremeMacDetectedOnLockedPort
Objects : {  extremeMacSecurityVlanIfIndex, extremeMacSecurityVlanDescr,
extremeMacSecurityVlanId, extremeMacSecurityMacAddress, extremeMacSecurityPortIfIndex }
## OID     : "1.3.6.1.4.1.1916.4.3.0.3"
object  : extremeMacSecurityPortIfIndex    type : Integer32
object  : extremeMacSecurityMacAddress     type : MacAddress
object  : extremeMacSecurityVlanId         type : Integer32
object  : extremeMacSecurityVlanDescr      type : DisplayString
object  : extremeMacSecurityVlanIfIndex    type : Integer32
extreme TrapsextremeMacDetectedOnLockedPort
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.197

extremeMacLimitExceeded
## Description
This trap will be generated, for a port on which limit-learning has been configured, when a new MAC
address exceeding the limit is learnt on that port.
Object ID
## 1.3.6.1.4.1.1916.4.3.0.1
Trap    : extremeMacLimitExceeded
Objects : {  extremeMacSecurityVlanIfIndex, extremeMacSecurityVlanDescr,
extremeMacSecurityMacAddress, extremeMacSecurityPortIfIndex, extremeMacSecurityVlanId }
## OID     : "1.3.6.1.4.1.1916.4.3.0.1"
object  : extremeMacSecurityVlanId         type : Integer32
object  : extremeMacSecurityPortIfIndex    type : Integer32
object  : extremeMacSecurityMacAddress     type : MacAddress
object  : extremeMacSecurityVlanDescr      type : DisplayString
object  : extremeMacSecurityVlanIfIndex    type : Integer32
extremeMacLimitExceededextreme Traps
98ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeMACTrackingAdd
## Description
The specified MAC address was added to the FDB on the mentioned port and VLAN.
Object ID
## 1.3.6.1.4.1.1916.1.16.6.0.1
Trap    : extremeMACTrackingAdd
Objects : {  extremeMacTrackingMacAddress, extremeMacTrackingVlanIfIndex,
extremeMacTrackingPortIfIndex }
## OID     : "1.3.6.1.4.1.1916.1.16.6.0.1"
object  : extremeMacTrackingPortIfIndex    type : Integer32
object  : extremeMacTrackingVlanIfIndex    type : Integer32
object  : extremeMacTrackingMacAddress     type : MacAddress
extreme TrapsextremeMACTrackingAdd
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.199

extremeMACTrackingDel
## Description
The specified MAC address was deleted from the FDB on the mentioned port and VLAN.
Object ID
## 1.3.6.1.4.1.1916.1.16.6.0.2
Trap    : extremeMACTrackingDel
Objects : {  extremeMacTrackingMacAddress, extremeMacTrackingVlanIfIndex,
extremeMacTrackingPortIfIndex }
## OID     : "1.3.6.1.4.1.1916.1.16.6.0.2"
object  : extremeMacTrackingPortIfIndex    type : Integer32
object  : extremeMacTrackingVlanIfIndex    type : Integer32
object  : extremeMacTrackingMacAddress     type : MacAddress
extremeMACTrackingDelextreme Traps
100ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeMACTrackingMove
## Description
The specified MAC address was moved from the previous port to the new port on the specified VLAN.
Object ID
## 1.3.6.1.4.1.1916.1.16.6.0.3
Trap    : extremeMACTrackingMove
Objects : {  extremeMacTrackingMacAddress, extremeMacTrackingVlanIfIndex,
extremeMacTrackingPrevPortIfIndex, extremeMacTrackingPortIfIndex }
## OID     : "1.3.6.1.4.1.1916.1.16.6.0.3"
object  : extremeMacTrackingPortIfIndex     type : Integer32
object  : extremeMacTrackingPrevPortIfIndex type : Integer32
object  : extremeMacTrackingVlanIfIndex     type : Integer32
object  : extremeMacTrackingMacAddress      type : MacAddress
extreme TrapsextremeMACTrackingMove
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1101

extremeMlagAltPathDown
## Description
This notification is sent when the alternate path to MLAG peer is down. This can happen when either
alternate path or remote peer is down or the ISC link has come up.
Object ID
## 1.3.6.1.4.1.1916.1.41.3.0.4
Trap    : extremeMlagAltPathDown
Objects : {  extremeMlagAlternatePeerAddrType, extremeMlagAlternatePeerIP }
## OID     : "1.3.6.1.4.1.1916.1.41.3.0.4"
object  : extremeMlagAlternatePeerAddrType type : InetAddressType
object  : extremeMlagAlternatePeerIP       type : InetAddress
extremeMlagAltPathDownextreme Traps
102ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeMlagAltPathUp
## Description
This notification is sent when the ISC goes down and the alternate path to MLAG peer comes up.
Object ID
## 1.3.6.1.4.1.1916.1.41.3.0.3
Trap    : extremeMlagAltPathUp
Objects : {  extremeMlagAlternatePeerAddrType, extremeMlagAlternatePeerIP }
## OID     : "1.3.6.1.4.1.1916.1.41.3.0.3"
object  : extremeMlagAlternatePeerAddrType type : InetAddressType
object  : extremeMlagAlternatePeerIP       type : InetAddress
extreme TrapsextremeMlagAltPathUp
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1103

extremeMlagPeerDown
## Description
This notification is sent when health check messages are not received from the peer MLAG switch for 3
times the configured hello interval.
Object ID
## 1.3.6.1.4.1.1916.1.41.3.0.2
Trap    : extremeMlagPeerDown
Objects : {  extremeMlagPeerName }
## OID     : "1.3.6.1.4.1.1916.1.41.3.0.2"
object  : extremeMlagPeerName              type : DisplayString
extremeMlagPeerDownextreme Traps
104ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeMlagPeerUp
## Description
This trap is sent when the MLAG peer comes up.
Object ID
## 1.3.6.1.4.1.1916.1.41.3.0.1
Trap    : extremeMlagPeerUp
Objects : {  extremeMlagPeerName }
## OID     : "1.3.6.1.4.1.1916.1.41.3.0.1"
object  : extremeMlagPeerName              type : DisplayString
extreme TrapsextremeMlagPeerUp
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1105

extremeMplsLdpSessionStatusChange
## Description
This notification is generated when the value of 'mplsLdpSessionState' (rfc3815) enters or leaves the
'operational(5)' state.
Object ID
## 1.3.6.1.4.1.1916.1.37.0.4
Trap    : extremeMplsLdpSessionStatusChange
Objects : {  extremeMplsNotifLdpEntityLdpId, extremeMplsNotifLdpEntityIndex,
extremeMplsNotifLdpPeerLdpId, extremeMplsNotifLdpSessionState,
extremeMplsNotifLdpSessionDiscontinuityTime }
## OID     : "1.3.6.1.4.1.1916.1.37.0.4"
object  : extremeMplsNotifLdpSessionDiscontinuityTime type : TimeStamp
object  : extremeMplsNotifLdpSessionState  type : INTEGER
object  : extremeMplsNotifLdpPeerLdpId     type : MplsLdpIdentifier
object  : extremeMplsNotifLdpEntityIndex   type : IndexInteger
object  : extremeMplsNotifLdpEntityLdpId   type : MplsLdpIdentifier
extremeMplsLdpSessionStatusChangeextreme Traps
106ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeMplsTunnelStatusChange
## Description
This notification is generated when the mplsTunnelOperStatus object for a te-lsp transitions from up(1)
to down(2) or from down(2) to up(1). This new state is indicated by the included value of
mplsTunnelOperStatus.
Object ID
## 1.3.6.1.4.1.1916.1.37.0.3
Trap    : extremeMplsTunnelStatusChange
Objects : {  extremeMplsNotifTunnelIndex, extremeMplsNotifTunnelInstance,
extremeMplsNotifTunnelIngressLSRId, extremeMplsNotifTunnelEgressLSRId,
extremeMplsNotifTunnelAdminStatus, extremeMplsNotifTunnelOperStatus }
## OID     : "1.3.6.1.4.1.1916.1.37.0.3"
object  : extremeMplsNotifTunnelOperStatus   type : INTEGER
object  : extremeMplsNotifTunnelAdminStatus  type : INTEGER
object  : extremeMplsNotifTunnelEgressLSRId  type : MplsExtendedTunnelId
object  : extremeMplsNotifTunnelIngressLSRId type : MplsExtendedTunnelId
object  : extremeMplsNotifTunnelInstance     type : MplsTunnelInstanceIndex
object  : extremeMplsNotifTunnelIndex        type : MplsTunnelIndex
extreme Traps
extremeMplsTunnelStatusChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1107

extremeModuleStateChanged
## Description
Signifies that the value of the extremeSlotModuleState for the specified extremeSlotNumber has
changed. Traps will be reported only for significant states.
Object ID
## 1.3.6.1.4.1.1916.0.15
Trap    : extremeModuleStateChanged
Objects : {  sysUpTime, extremeSlotNumber, extremeSlotModuleConfiguredType,
extremeSlotModuleInsertedType, extremeSlotModuleState }
## OID     : "1.3.6.1.4.1.1916.0.15"
object  : extremeSlotModuleState           type : INTEGER
object  : extremeSlotModuleInsertedType    type : SlotType
object  : extremeSlotModuleConfiguredType  type : SlotType
object  : extremeSlotNumber                type : Integer32
object  : sysUpTime                        type : TimeTicks
extremeModuleStateChangedextreme Traps
108ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeMsmFailoverTrap
## Description
MSM failover occurred.
Object ID
## 1.3.6.1.4.1.1916.4.1.0.5
Trap    : extremeMsmFailoverTrap
Objects : {  sysDescr, extremeMasterMSMSlot, extremeMsmFailoverCause }
## OID     : "1.3.6.1.4.1.1916.4.1.0.5"
object  : extremeMsmFailoverCause          type : INTEGER
object  : extremeMasterMSMSlot             type : Integer32
object  : sysDescr                         type : DisplayString
extreme TrapsextremeMsmFailoverTrap
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1109

extremeNetloginAuthFailure
## Description
This trap will be generated upon authentication failure for a netlogin supplicant.
Object ID
## 1.3.6.1.4.1.1916.4.3.0.6
Trap    : extremeNetloginAuthFailure
Objects : {  extremeNetloginStationMac, extremeNetloginStationAddr,
extremeNetloginPortIfIndex, extremeNetloginAuthType, extremeNetloginSystemTime,
extremeNetloginUser, extremeNetloginSrcVlan, extremeNetloginDestVlan,
extremeNetloginSessionStatus, extremeNetloginMoveFromVlanList,
extremeNetloginMoveToVlanList }
## OID     : "1.3.6.1.4.1.1916.4.3.0.6"
object  : extremeNetloginMoveToVlanList    type : DisplayString
object  : extremeNetloginMoveFromVlanList  type : DisplayString
object  : extremeNetloginSessionStatus     type : INTEGER
object  : extremeNetloginDestVlan          type : DisplayString
object  : extremeNetloginSrcVlan           type : DisplayString
object  : extremeNetloginUser              type : DisplayString
object  : extremeNetloginSystemTime        type : TimeStamp
object  : extremeNetloginAuthType          type : ClientAuthType
object  : extremeNetloginPortIfIndex       type : Integer32
object  : extremeNetloginStationAddr       type : IpAddress
object  : extremeNetloginStationMac        type : MacAddress
extremeNetloginAuthFailure
extreme Traps
110ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeNetloginUserLogin
## Description
This trap will be generated when a netlogin supplicant passes authentication and logs in successfully
into the network.
Object ID
## 1.3.6.1.4.1.1916.4.3.0.4
Trap    : extremeNetloginUserLogin
Objects : {  extremeNetloginStationMac, extremeNetloginStationAddr,
extremeNetloginPortIfIndex, extremeNetloginAuthType, extremeNetloginSystemTime,
extremeNetloginUser, extremeNetloginSrcVlan, extremeNetloginDestVlan,
extremeNetloginSessionStatus, extremeNetloginAuthDataBase,
extremeNetloginMoveFromVlanList, extremeNetloginMoveToVlanList }
## OID     : "1.3.6.1.4.1.1916.4.3.0.4"
object  : extremeNetloginMoveToVlanList    type : DisplayString
object  : extremeNetloginMoveFromVlanList  type : DisplayString
object  : extremeNetloginAuthDataBase      type : DisplayString
object  : extremeNetloginSessionStatus     type : INTEGER
object  : extremeNetloginDestVlan          type : DisplayString
object  : extremeNetloginSrcVlan           type : DisplayString
object  : extremeNetloginUser              type : DisplayString
object  : extremeNetloginSystemTime        type : TimeStamp
object  : extremeNetloginAuthType          type : ClientAuthType
object  : extremeNetloginPortIfIndex       type : Integer32
object  : extremeNetloginStationAddr       type : IpAddress
object  : extremeNetloginStationMac        type : MacAddress
extreme Traps
extremeNetloginUserLogin
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1111

extremeNetloginUserLogout
## Description
This trap will be generated when a netlogin supplicant logs out. This trap is meant to notify logout event
only for already authenticated and logged in supplicant.
Object ID
## 1.3.6.1.4.1.1916.4.3.0.5
Trap    : extremeNetloginUserLogout
Objects : {  extremeNetloginStationMac, extremeNetloginStationAddr,
extremeNetloginPortIfIndex, extremeNetloginAuthType, extremeNetloginSystemTime,
extremeNetloginUser, extremeNetloginSrcVlan, extremeNetloginDestVlan,
extremeNetloginSessionStatus, extremeNetloginMoveFromVlanList,
extremeNetloginMoveToVlanList }
## OID     : "1.3.6.1.4.1.1916.4.3.0.5"
object  : extremeNetloginMoveToVlanList    type : DisplayString
object  : extremeNetloginMoveFromVlanList  type : DisplayString
object  : extremeNetloginSessionStatus     type : INTEGER
object  : extremeNetloginDestVlan          type : DisplayString
object  : extremeNetloginSrcVlan           type : DisplayString
object  : extremeNetloginUser              type : DisplayString
object  : extremeNetloginSystemTime        type : TimeStamp
object  : extremeNetloginAuthType          type : ClientAuthType
object  : extremeNetloginPortIfIndex       type : Integer32
object  : extremeNetloginStationAddr       type : IpAddress
object  : extremeNetloginStationMac        type : MacAddress
extremeNetloginUserLogout
extreme Traps
112ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeOspfv3IfConfigError
## Description
An extremeOspfv3IfConfigError notification signifies that a packet has been received on a non-virtual
interface from a router whose configuration parameters conflict with this router's configuration
parameters. Note that the event optionMismatch should cause a notification only if it prevents an
adjacency from forming.
Object ID
## 1.3.6.1.4.1.1916.1.50.0.4
Trap    : extremeOspfv3IfConfigError
Objects : {  extremeOspfv3RouterId, extremeOspfv3IfState, extremeOspfv3PacketSrc,
extremeOspfv3ConfigErrorType, extremeOspfv3PacketType }
## OID     : "1.3.6.1.4.1.1916.1.50.0.4"
object  : extremeOspfv3RouterId            type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3IfState             type : INTEGER
object  : extremeOspfv3PacketSrc           type : InetAddressIPv6
object  : extremeOspfv3ConfigErrorType     type : INTEGER
object  : extremeOspfv3PacketType          type : INTEGER
extreme TrapsextremeOspfv3IfConfigError
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1113

extremeOspfv3IfStateChange
## Description
An extremeOspfv3IfStateChange notification signifies that there has been a change in the state of a
non-virtual OSPFv3 interface. This notification should be generated when the interface state regresses
(e.g., goes from DR to Down) or progresses to a terminal state (i.e., Point-to-Point, DR Other, DR, or
## Backup).
Object ID
## 1.3.6.1.4.1.1916.1.50.0.6
Trap    : extremeOspfv3IfStateChange
Objects : {  extremeOspfv3RouterId, extremeOspfv3IfState }
## OID     : "1.3.6.1.4.1.1916.1.50.0.6"
object  : extremeOspfv3RouterId            type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3IfState             type : INTEGER
extremeOspfv3IfStateChangeextreme Traps
114ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeOspfv3NbrRestartHelperStatusChange
## Description
An extremeOspfv3NbrRestartHelperStatusChange notification signifies that there has been a change in
the graceful restart helper state for the neighbor. This notification should be generated when the
neighbor restart helper status transitions for a neighbor.
Object ID
## 1.3.6.1.4.1.1916.1.50.0.8
Trap    : extremeOspfv3NbrRestartHelperStatusChange
Objects : {  extremeOspfv3RouterId, extremeOspfv3NbrRestartHelperStatus,
extremeOspfv3NbrRestartHelperAge, extremeOspfv3NbrRestartHelperExitRc }
## OID     : "1.3.6.1.4.1.1916.1.50.0.8"
object  : extremeOspfv3RouterId               type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3NbrRestartHelperStatus type : INTEGER
object  : extremeOspfv3NbrRestartHelperAge    type : ExtremeOspfv3UpToRefreshIntervalTc
object  : extremeOspfv3NbrRestartHelperExitRc type : INTEGER
extreme TrapsextremeOspfv3NbrRestartHelperStatusChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1115

extremeOspfv3NbrStateChange
## Description
An extremeOspfv3NbrStateChange notification signifies that there has been a change in the state of a
non-virtual OSPFv3 neighbor. This notification should be generated when the neighbor state regresses
(e.g., goes from Attempt or Full to 1-Way or own) or progresses to a terminal state (e.g., 2-Way or Full).
When a neighbor transitions from or to Full on non-broadcast multi-access and broadcast networks, the
notification should be generated by the Designated Router. A Designated Router transitioning to Down
will be noted by ospfIfStateChange.
Object ID
## 1.3.6.1.4.1.1916.1.50.0.2
Trap    : extremeOspfv3NbrStateChange
Objects : {  extremeOspfv3RouterId, extremeOspfv3NbrState }
## OID     : "1.3.6.1.4.1.1916.1.50.0.2"
object  : extremeOspfv3RouterId            type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3NbrState            type : INTEGER
extremeOspfv3NbrStateChangeextreme Traps
116ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeOspfv3NssaTranslatorStatusChange
## Description
An extremeOspfv3NssaTranslatorStatusChange notification indicates that there has been a change in
the router's ability to translate OSPFv3 NSSA LSAs into OSPFv3 External LSAs. This notification should
be generated when the Translator Status transitions from or to any defined status on a per-area basis.
Object ID
## 1.3.6.1.4.1.1916.1.50.0.7
Trap    : extremeOspfv3NssaTranslatorStatusChange
Objects : {  extremeOspfv3RouterId, extremeOspfv3AreaNssaTranslatorState }
## OID     : "1.3.6.1.4.1.1916.1.50.0.7"
object  : extremeOspfv3RouterId                type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3AreaNssaTranslatorState type : INTEGER
extreme TrapsextremeOspfv3NssaTranslatorStatusChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1117

extremeOspfv3VirtIfConfigError
## Description
An extremeOspfv3VirtIfConfigError notification signifies that a packet has been received on a virtual
interface from a router whose configuration parameters conflict with this router's configuration
parameters. Note that the event optionMismatch should cause a notification only if it prevents an
adjacency from forming.
Object ID
## 1.3.6.1.4.1.1916.1.50.0.5
Trap    : extremeOspfv3VirtIfConfigError
Objects : {  extremeOspfv3RouterId, extremeOspfv3VirtIfState,
extremeOspfv3ConfigErrorType, extremeOspfv3PacketType }
## OID     : "1.3.6.1.4.1.1916.1.50.0.5"
object  : extremeOspfv3RouterId            type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3VirtIfState         type : INTEGER
object  : extremeOspfv3ConfigErrorType     type : INTEGER
object  : extremeOspfv3PacketType          type : INTEGER
extremeOspfv3VirtIfConfigErrorextreme Traps
118ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeOspfv3VirtIfStateChange
## Description
An extremeOspfv3VirtIfStateChange notification signifies that there has been a change in the state of
an OSPFv3 virtual interface.
This notification should be generated when the interface state regresses (e.g., goes from Point-to-Point
to Down) or progresses to a terminal state (i.e., Point-to-Point).
Object ID
## 1.3.6.1.4.1.1916.1.50.0.1
Trap    : extremeOspfv3VirtIfStateChange
Objects : {  extremeOspfv3RouterId, extremeOspfv3VirtIfState }
## OID     : "1.3.6.1.4.1.1916.1.50.0.1"
object  : extremeOspfv3RouterId            type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3VirtIfState         type : INTEGER
extreme TrapsextremeOspfv3VirtIfStateChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1119

extremeOspfv3VirtNbrRestartHelperStatusChange
## Description
An extremeOspfv3VirtNbrRestartHelperStatusChange notification signifies that there has been a
change in the graceful restart helper state for the virtual neighbor. This notification should be generated
when the virtual neighbor restart helper status transitions for a virtual neighbor.
Object ID
## 1.3.6.1.4.1.1916.1.50.0.9
Trap    : extremeOspfv3VirtNbrRestartHelperStatusChange
Objects : {  extremeOspfv3RouterId, extremeOspfv3VirtNbrRestartHelperStatus,
extremeOspfv3VirtNbrRestartHelperAge, extremeOspfv3VirtNbrRestartHelperExitRc }
## OID     : "1.3.6.1.4.1.1916.1.50.0.9"
object  : extremeOspfv3RouterId                   type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3VirtNbrRestartHelperStatus type : INTEGER
object  : extremeOspfv3VirtNbrRestartHelperAge    type :
ExtremeOspfv3UpToRefreshIntervalTc
object  : extremeOspfv3VirtNbrRestartHelperExitRc type : INTEGER
extremeOspfv3VirtNbrRestartHelperStatusChangeextreme Traps
120ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeOspfv3VirtNbrStateChange
## Description
An extremeOspfv3VirtNbrStateChange notification signifies that there has been a change in the state of
an OSPFv3 virtual neighbor. This notification should be generated when the neighbor state regresses
(e.g., goes from Attempt or Full to 1-Way or Down) or progresses to a terminal state (e.g., Full).
Object ID
## 1.3.6.1.4.1.1916.1.50.0.3
Trap    : extremeOspfv3VirtNbrStateChange
Objects : {  extremeOspfv3RouterId, extremeOspfv3VirtNbrState }
## OID     : "1.3.6.1.4.1.1916.1.50.0.3"
object  : extremeOspfv3RouterId            type : ExtremeOspfv3RouterIdTc
object  : extremeOspfv3VirtNbrState        type : INTEGER
extreme TrapsextremeOspfv3VirtNbrStateChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1121

extremeOverheat
## Description
An overheat notification indicates that the on-board temperature sensor has reported a temperature
that is outside the normal operating range (either higher than the maximum or lower than the minimum
of the range) and the switch is in an overheat (or overcold) condition.
Object ID
## 1.3.6.1.4.1.1916.0.6
Trap    : extremeOverheat
Objects : {  sysUpTime, sysDescr, extremeCurrentTemperature }
## OID     : "1.3.6.1.4.1.1916.0.6"
object  : extremeCurrentTemperature        type : INTEGER
object  : sysDescr                         type : DisplayString
object  : sysUpTime                        type : TimeTicks
extremeOverheatextreme Traps
122ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeOverheatNormal
## Description
An overheat (return to) normal notification indicates that the on-board tempature sensor has reported
a temperature that has returned to within the normal operating range from having been in an overheat
(or overcold) condition. The temperature of the unit has sufficiently cooled to be below the maximum
(or warmed to be above the minimum) of the normal operating range.
Object ID
## 1.3.6.1.4.1.1916.4.1.0.8
Trap    : extremeOverheatNormal
Objects : {  sysDescr, extremeCurrentTemperature }
## OID     : "1.3.6.1.4.1.1916.4.1.0.8"
object  : extremeCurrentTemperature        type : INTEGER
object  : sysDescr                         type : DisplayString
extreme TrapsextremeOverheatNormal
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1123

extremePortMauRestrictionTrap
## Description
This trap is sent whenever a restricted MAU is inserted or removed, or a port attached to a restricted
MAU is enabled.
Object ID
## 1.3.6.1.4.1.1916.1.4.13.2.0.2
Trap    : extremePortMauRestrictionTrap
Objects : {  ifIndex, extremePortMauRestrict }
## OID     : "1.3.6.1.4.1.1916.1.4.13.2.0.2"
object  : ifIndex                          type : InterfaceIndex
object  : extremePortMauRestrict           type : DisplayString
extremePortMauRestrictionTrapextreme Traps
124ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremePowerSupplyFail
## Description
One or more sources of power to this agent has failed. Presumably a redundant power-supply has taken
over.
Object ID
## 1.3.6.1.4.1.1916.0.10
Trap    : extremePowerSupplyFail
Objects : {  sysUpTime, sysDescr, extremePowerSupplyNumber }
## OID     : "1.3.6.1.4.1.1916.0.10"
object  : sysUpTime                        type : TimeTicks
object  : sysDescr                         type : DisplayString
object  : extremePowerSupplyNumber         type : Integer32
extreme TrapsextremePowerSupplyFail
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1125

extremePowerSupplyGood
## Description
One or more previously bad sources of power to this agent has come back to life without causing an
agent restart.
Object ID
## 1.3.6.1.4.1.1916.0.11
Trap    : extremePowerSupplyGood
Objects : {  sysUpTime, sysDescr, extremePowerSupplyNumber }
## OID     : "1.3.6.1.4.1.1916.0.11"
object  : sysUpTime                        type : TimeTicks
object  : sysDescr                         type : DisplayString
object  : extremePowerSupplyNumber         type : Integer32
extremePowerSupplyGoodextreme Traps
126ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremePsuPowerStatus
## Description
Trap to indicate change in status of Power Supply.
Object ID
## 1.3.6.1.4.1.1916.1.1.6.0.3
Trap    : extremePsuPowerStatus
Objects : {  sysDescr, extremePowerSupplyNumber, extremePowerSupplyStatus }
## OID     : "1.3.6.1.4.1.1916.1.1.6.0.3"
object  : sysDescr                         type : DisplayString
object  : extremePowerSupplyNumber         type : Integer32
object  : extremePowerSupplyStatus         type : INTEGER
extreme TrapsextremePsuPowerStatus
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1127

extremePwDeleted
## Description
This notification is generated when a PW has been deleted.
Object ID
## 1.3.6.1.4.1.1916.1.37.0.2
Trap    : extremePwDeleted
Objects : {  extremePwNotificationPwIndex, extremePwNotificationPeerAddrType,
extremePwNotificationPeerAddr }
## OID     : "1.3.6.1.4.1.1916.1.37.0.2"
object  : extremePwNotificationPeerAddr     type : InetAddress
object  : extremePwNotificationPeerAddrType type : InetAddressType
object  : extremePwNotificationPwIndex      type : PwIndexType
extremePwDeletedextreme Traps
128ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremePwLspAdded
## Description
This notification is generated when an entry is added to the extremePwLspOutboundMappingTable
table and the extremePwLspPerfTable table.
Object ID
## 1.3.6.1.4.1.1916.1.37.0.6
Trap    : extremePwLspAdded
Objects : {  extremePwNotificationPwIndex, extremePwNotificationLspIndex }
## OID     : "1.3.6.1.4.1.1916.1.37.0.6"
object  : extremePwNotificationLspIndex    type : Unsigned32
object  : extremePwNotificationPwIndex     type : PwIndexType
extreme TrapsextremePwLspAdded
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1129

extremePwLspDeleted
## Description
This notification is generated when an entry is deleted from the extremePwLspOutboundMappingTable
table and the extremePwLspPerfTable table.
Object ID
## 1.3.6.1.4.1.1916.1.37.0.7
Trap    : extremePwLspDeleted
Objects : {  extremePwNotificationPwIndex, extremePwNotificationLspIndex }
## OID     : "1.3.6.1.4.1.1916.1.37.0.7"
object  : extremePwNotificationLspIndex    type : Unsigned32
object  : extremePwNotificationPwIndex     type : PwIndexType
extremePwLspDeletedextreme Traps
130ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremePwStatusChange
## Description
This notification is generated when the pwOperStatus object for a pseudowire transitions from up (1) to
down (2) or from down (2) to up (1).
Object ID
## 1.3.6.1.4.1.1916.1.37.0.1
Trap    : extremePwStatusChange
Objects : {  extremePwNotificationPwIndex, extremePwNotificationPwOperStatus }
## OID     : "1.3.6.1.4.1.1916.1.37.0.1"
object  : extremePwNotificationPwOperStatus type : PwOperStatusTC
object  : extremePwNotificationPwIndex      type : PwIndexType
extreme TrapsextremePwStatusChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1131

extremeRateLimitExceededAlarm
## Description
This Notification indicates the first time a poll of a Rate-Limited Port has a non-zero counter.
Object ID
## 1.3.6.1.4.1.1916.1.4.16
Trap    : extremeRateLimitExceededAlarm
Objects : {  ifIndex }
## OID     : "1.3.6.1.4.1.1916.1.4.16"
object  : ifIndex                          type : InterfaceIndex
extremeRateLimitExceededAlarmextreme Traps
132ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeRCSSHAuthFailed
## Description
When an SSH authentication request is failed, this trap is sent with details of username, IP address and
time of attempt.
Object ID
## 1.3.6.1.4.1.1916.1.53.0.6
Trap    : extremeRCSSHAuthFailed
Objects : {  extremeRCSSHLastAuthFailUser, extremeRCSSHLastAuthFailType,
extremeRCSSHLastAuthFailHost, extremeRCSSHLastAuthFailTime }
## OID     : "1.3.6.1.4.1.1916.1.53.0.6"
object  : extremeRCSSHLastAuthFailUser     type : DisplayString
object  : extremeRCSSHLastAuthFailType     type : InetAddressType
object  : extremeRCSSHLastAuthFailHost     type : InetAddress
object  : extremeRCSSHLastAuthFailTime     type : DisplayString
extreme TrapsextremeRCSSHAuthFailed
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1133

extremeRCSSHSessionLogin
## Description
When a user logs in through SSH, this trap is sent with information of IP address of user and time of
login.
Object ID
## 1.3.6.1.4.1.1916.1.53.0.4
Trap    : extremeRCSSHSessionLogin
Objects : {  extremeRCSSHLastLoginType, extremeRCSSHLastLoginHost,
extremeRCSSHLastLoginTime }
## OID     : "1.3.6.1.4.1.1916.1.53.0.4"
object  : extremeRCSSHLastLoginType        type : InetAddressType
object  : extremeRCSSHLastLoginHost        type : InetAddress
object  : extremeRCSSHLastLoginTime        type : DisplayString
extremeRCSSHSessionLoginextreme Traps
134ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeRCSSHSessionLogout
## Description
When a user logs out of an SSH session, this trap is sent with information of IP address of user and time
of logout.
Object ID
## 1.3.6.1.4.1.1916.1.53.0.5
Trap    : extremeRCSSHSessionLogout
Objects : {  extremeRCSSHLastLogoutType, extremeRCSSHLastLogoutHost,
extremeRCSSHLastLogoutTime }
## OID     : "1.3.6.1.4.1.1916.1.53.0.5"
object  : extremeRCSSHLastLogoutType       type : InetAddressType
object  : extremeRCSSHLastLogoutHost       type : InetAddress
object  : extremeRCSSHLastLogoutTime       type : DisplayString
extreme TrapsextremeRCSSHSessionLogout
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1135

extremeRCTelnetAuthFailed
## Description
When a telnet authentication request is failed, this trap is sent with details of username, IP address and
time of attempt.
Object ID
## 1.3.6.1.4.1.1916.1.53.0.3
Trap    : extremeRCTelnetAuthFailed
Objects : {  extremeRCTelnetLastAuthFailUser, extremeRCTelnetLastAuthFailType,
extremeRCTelnetLastAuthFailHost, extremeRCTelnetLastAuthFailTime }
## OID     : "1.3.6.1.4.1.1916.1.53.0.3"
object  : extremeRCTelnetLastAuthFailUser  type : DisplayString
object  : extremeRCTelnetLastAuthFailType  type : InetAddressType
object  : extremeRCTelnetLastAuthFailHost  type : InetAddress
object  : extremeRCTelnetLastAuthFailTime  type : DisplayString
extremeRCTelnetAuthFailedextreme Traps
136ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeRCTelnetSessionLogin
## Description
When a user logs in through telnet, this trap is sent with information of IP address of and time of login.
Object ID
## 1.3.6.1.4.1.1916.1.53.0.1
Trap    : extremeRCTelnetSessionLogin
Objects : {  extremeRCTelnetLastLoginType, extremeRCTelnetLastLoginHost,
extremeRCTelnetLastLoginTime }
## OID     : "1.3.6.1.4.1.1916.1.53.0.1"
object  : extremeRCTelnetLastLoginType     type : InetAddressType
object  : extremeRCTelnetLastLoginHost     type : InetAddress
object  : extremeRCTelnetLastLoginTime     type : DisplayString
extreme TrapsextremeRCTelnetSessionLogin
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1137

extremeRCTelnetSessionLogout
## Description
When a user logs out of a telnet session, this trap is sent with information of IP address of user and time
of logout.
Object ID
## 1.3.6.1.4.1.1916.1.53.0.2
Trap    : extremeRCTelnetSessionLogout
Objects : {  extremeRCTelnetLastLogoutType, extremeRCTelnetLastLogoutHost,
extremeRCTelnetLastLogoutTime }
## OID     : "1.3.6.1.4.1.1916.1.53.0.2"
object  : extremeRCTelnetLastLogoutType    type : InetAddressType
object  : extremeRCTelnetLastLogoutHost    type : InetAddress
object  : extremeRCTelnetLastLogoutTime    type : DisplayString
extremeRCTelnetSessionLogoutextreme Traps
138ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeServiceLicenseExpiration
## Description
The service expiry notification is generated about 90 days service contract expiration, then 60, 30, 7
days and daily after that.
Object ID
## 1.3.6.1.4.1.1916.1.32.3.0.2
Trap    : extremeServiceLicenseExpiration
Objects : {  extremeServiceLicenseExpiryDate, extremeServiceLicenseType,
imageDescription, noOfDaysLeft }
## OID     : "1.3.6.1.4.1.1916.1.32.3.0.2"
object  : noOfDaysLeft                     type : INTEGER
object  : imageDescription                 type : DisplayString
object  : extremeServiceLicenseType        type : DisplayString
object  : extremeServiceLicenseExpiryDate  type : DisplayString
extreme TrapsextremeServiceLicenseExpiration
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1139

extremeStackingPortStatusChanged
## Description
The extremeStackingPortStatusChanged notification is generated when the operational status of the
stacking port changes.
Object ID
## 1.3.6.1.4.1.1916.1.33.4.0.3
Trap    : extremeStackingPortStatusChanged
Objects : {  ifIndex, extremeStackingPortRemoteMac, extremeStackingPortLinkSpeed,
extremeStackingPortLinkStatus }
## OID     : "1.3.6.1.4.1.1916.1.33.4.0.3"
object  : extremeStackingPortLinkStatus    type : INTEGER
object  : extremeStackingPortLinkSpeed     type : Unsigned32
object  : extremeStackingPortRemoteMac     type : MacAddress
object  : ifIndex                          type : INTEGER
extremeStackingPortStatusChangedextreme Traps
140ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeStackMemberOverheat
## Description
The extremeStackMemberOverheat notification is generated when the temperature of the stack
member reaches the threshold temperature.
Object ID
## 1.3.6.1.4.1.1916.1.33.4.0.1
Trap    : extremeStackMemberOverheat
Objects : {  sysUpTime, sysDescr, extremeCurrentTemperature, extremeStackMemberSlotId }
## OID     : "1.3.6.1.4.1.1916.1.33.4.0.1"
object  : extremeStackMemberSlotId         type : INTEGER
object  : extremeCurrentTemperature        type : INTEGER
object  : sysDescr                         type : DisplayString
object  : sysUpTime                        type : TimeTicks
extreme TrapsextremeStackMemberOverheat
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1141

extremeStackMemberStatusChanged
## Description
The extremeStackMemberStatusChanged notification is generated when the operational status of the
stack member changes.
Object ID
## 1.3.6.1.4.1.1916.1.33.4.0.2
Trap    : extremeStackMemberStatusChanged
Objects : {  extremeStackMemberSlotId, extremeStackMemberOperStatus }
## OID     : "1.3.6.1.4.1.1916.1.33.4.0.2"
object  : extremeStackMemberOperStatus     type : INTEGER
object  : extremeStackMemberSlotId         type : INTEGER
extremeStpPortLoopProtectEventDetected
## Description
A Loop protect event has been detected.
Object ID
## 1.3.6.1.4.1.1916.1.17.4.0.2
Trap    : extremeStpPortLoopProtectEventDetected
Objects : {  extremeStpDomainPortInstance }
## OID     : "1.3.6.1.4.1.1916.1.17.4.0.2"
object  : extremeStpDomainPortInstance     type : Integer32
extremeStpEdgePortLoopDetected
## Description
A Loop has been detected and the port will be disabled.
Object ID
## 1.3.6.1.4.1.1916.1.17.4.0.1
Trap    : extremeStpEdgePortLoopDetected
Objects : {  extremeStpDomainStpdInstance, extremeStpDomainPortInstance }
## OID     : "1.3.6.1.4.1.1916.1.17.4.0.1"
object  : extremeStpDomainPortInstance     type : Integer32
object  : extremeStpDomainStpdInstance     type : Integer32
extremeStackMemberStatusChanged
extreme Traps
142ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeSwMonitorCpuUtilization
## Description
Notification of process exceeding CPU utilization threshold. Notification is send every
extremeCpuMonitorInterval value in seconds until utilization falls below threshold.
Object ID
## 1.3.6.1.4.1.1916.1.32.3.0.1
Trap    : extremeSwMonitorCpuUtilization
Objects : {  extremeCpuMonitorSlotId, extremeCpuMonitorProcessName,
extremeCpuMonitorCurrentUtilization, extremeCpuMonitorThreshold }
## OID     : "1.3.6.1.4.1.1916.1.32.3.0.1"
object  : extremeCpuMonitorThreshold          type : INTEGER
object  : extremeCpuMonitorCurrentUtilization type : DisplayString
object  : extremeCpuMonitorProcessName        type : DisplayString
object  : extremeCpuMonitorSlotId             type : Unsigned32
extreme TrapsextremeSwMonitorCpuUtilization
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1143

extremeSwMonitorCpuUtilizationNormal
## Description
Notification of process CPU utilization falling below threshold. The generation of this notification
corresponds with the extremeSwMonitorCpuUtilization (CPU excessed threshold) notification. When
the CPU utilization of the process that triggered the extremeSwMonitorCpuUtilization notification falls
back below the configured threshold, this (return to normal) notification will be generated.
Object ID
## 1.3.6.1.4.1.1916.1.32.3.0.4
Trap    : extremeSwMonitorCpuUtilizationNormal
Objects : {  extremeCpuMonitorSlotId, extremeCpuMonitorProcessName,
extremeCpuMonitorCurrentUtilization, extremeCpuMonitorThreshold }
## OID     : "1.3.6.1.4.1.1916.1.32.3.0.4"
object  : extremeCpuMonitorThreshold          type : INTEGER
object  : extremeCpuMonitorCurrentUtilization type : DisplayString
object  : extremeCpuMonitorProcessName        type : DisplayString
object  : extremeCpuMonitorSlotId             type : Unsigned32
extremeSwMonitorCpuUtilizationNormalextreme Traps
144ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeSystemPowerUsageNotification
## Description
Whenever the power usage is increased/decreased by the configured threshold value then the power
usage trap is generated if the trap is enabled.
Object ID
## 1.3.6.1.4.1.1916.1.1.6.0.4
Trap    : extremeSystemPowerUsageNotification
Objects : {  sysUpTime, sysDescr, extremeSystemPowerUsageValue,
extremeSystemPowerUsageUnitMultiplier }
## OID     : "1.3.6.1.4.1.1916.1.1.6.0.4"
object  : extremeSystemPowerUsageUnitMultiplier type : UnitMultiplier
object  : extremeSystemPowerUsageValue     type : Integer32
object  : sysDescr                         type : DisplayString
object  : sysUpTime                        type : TimeTicks
extreme TrapsextremeSystemPowerUsageNotification
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1145

extremeTrialLicenseExpiration
## Description
Trial license expiry notification is generated every day.
Object ID
## 1.3.6.1.4.1.1916.1.32.3.0.3
Trap    : extremeTrialLicenseExpiration
Objects : {  trialPeriod, imageDescription, noOfDaysLeft }
## OID     : "1.3.6.1.4.1.1916.1.32.3.0.3"
object  : noOfDaysLeft                     type : INTEGER
object  : imageDescription                 type : DisplayString
object  : trialPeriod                      type : INTEGER
extremeTrialLicenseExpirationextreme Traps
146ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeUnauthorizedPortForMacDetected
## Description
This trap will be generated when a MAC Address is learnt on a port on which it is not not authorized.
This will happen when the MAC address is statically configured as a 'secure mac' on some other port(s).
Object ID
## 1.3.6.1.4.1.1916.4.3.0.2
Trap    : extremeUnauthorizedPortForMacDetected
Objects : {  extremeMacSecurityVlanIfIndex, extremeMacSecurityVlanDescr,
extremeMacSecurityVlanId, extremeMacSecurityMacAddress, extremeMacSecurityPortIfIndex }
## OID     : "1.3.6.1.4.1.1916.4.3.0.2"
object  : extremeMacSecurityPortIfIndex    type : Integer32
object  : extremeMacSecurityMacAddress     type : MacAddress
object  : extremeMacSecurityVlanId         type : Integer32
object  : extremeMacSecurityVlanDescr      type : DisplayString
object  : extremeMacSecurityVlanIfIndex    type : Integer32
extreme TrapsextremeUnauthorizedPortForMacDetected
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1147

extremeVMDetectResult
## Description
This notification is generated after a VM is detected on a port and reflects the result of that operation.
Object ID
## 1.3.6.1.4.1.1916.1.39.5.0.5
Trap    : extremeVMDetectResult
Objects : {  extremeVMDetectedMAC, extremeVMDetectedIfIndex,
extremeVMDetectedIngressVPPName, extremeVMDetectedEgressVPPName,
extremeVMDetectedResultIngress, extremeVMDetectedResultEgress,
extremeVMDetectedOperStatus, extremeVMDetectedIngErrPolicies,
extremeVMDetectedEgrErrPolicies, extremeVMDetectedVPPResult, extremeVMDetectedVPPName,
extremeVMDetectedCounterInstallResult }
## OID     : "1.3.6.1.4.1.1916.1.39.5.0.5"
object  : extremeVMDetectedMAC             type : MacAddress
object  : extremeVMDetectedIfIndex         type : Integer32
object  : extremeVMDetectedIngressVPPName  type : DisplayString
object  : extremeVMDetectedEgressVPPName   type : DisplayString
object  : extremeVMDetectedResultIngress   type : INTEGER
object  : extremeVMDetectedResultEgress    type : INTEGER
object  : extremeVMDetectedOperStatus      type : INTEGER
object  : extremeVMDetectedIngErrPolicies  type : OctetString
object  : extremeVMDetectedEgrErrPolicies  type : OctetString
object  : extremeVMDetectedVPPResult       type : INTEGER
object  : extremeVMDetectedVPPName         type : DisplayString
object  : extremeVMDetectedCounterInstallResult type : CounterDirection
extremeVMDetectResult
extreme Traps
148ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeVMMapped
## Description
This notification is generated whenever a MAC is manually mapped to a local policy.
Object ID
## 1.3.6.1.4.1.1916.1.39.5.0.3
Trap    : extremeVMMapped
Objects : {  extremeVMMappingMAC, extremeVMMappingIngressVPPName,
extremeVMMappingEgressVPPName, extremeVMMappingVPPName }
## OID     : "1.3.6.1.4.1.1916.1.39.5.0.3"
object  : extremeVMMappingMAC              type : MacAddress
object  : extremeVMMappingIngressVPPName   type : DisplayString
object  : extremeVMMappingEgressVPPName    type : DisplayString
object  : extremeVMMappingVPPName          type : DisplayString
extreme TrapsextremeVMMapped
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1149

extremeVMUnDetectResult
## Description
This notification is generated after a VM is undetected (removed) from a port.
Object ID
## 1.3.6.1.4.1.1916.1.39.5.0.6
Trap    : extremeVMUnDetectResult
Objects : {  extremeVMDetectedMAC, extremeVMDetectedIfIndex }
## OID     : "1.3.6.1.4.1.1916.1.39.5.0.6"
object  : extremeVMDetectedMAC             type : MacAddress
object  : extremeVMDetectedIfIndex         type : Integer32
extremeVMUnDetectResultextreme Traps
150ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeVMUnMapped
## Description
This notification is generated whenever a MAC is manually unmapped to a local policy.
Object ID
## 1.3.6.1.4.1.1916.1.39.5.0.4
Trap    : extremeVMUnMapped
Objects : {  extremeVMMappingMAC, extremeVMMappingIngressVPPName,
extremeVMMappingEgressVPPName, extremeVMMappingVPPName }
## OID     : "1.3.6.1.4.1.1916.1.39.5.0.4"
object  : extremeVMMappingMAC              type : MacAddress
object  : extremeVMMappingIngressVPPName   type : DisplayString
object  : extremeVMMappingEgressVPPName    type : DisplayString
object  : extremeVMMappingVPPName          type : DisplayString
extreme TrapsextremeVMUnMapped
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1151

extremeVMVPPInvalid
## Description
A virutal port profile definition is invalid, indicating it cannot be applied to a port.
Object ID
## 1.3.6.1.4.1.1916.1.39.5.0.2
Trap    : extremeVMVPPInvalid
Objects : {  extremeVMVPPType, extremeVMVPPName }
## OID     : "1.3.6.1.4.1.1916.1.39.5.0.2"
object  : extremeVMVPPType                 type : INTEGER
object  : extremeVMVPPName                 type : DisplayString
extremeVMVPPInvalidextreme Traps
152ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

extremeVMVPPSyncFailed
## Description
A synchronization attempt failed.
Object ID
## 1.3.6.1.4.1.1916.1.39.5.0.1
Trap    : extremeVMVPPSyncFailed
Objects : {  extremeVMFTPServer, extremeVMFTPAddrType, extremeVMFTPServerType,
extremeVMLastSynchStatus, extremeVMVPPName, extremeVMVPPSynchType }
## OID     : "1.3.6.1.4.1.1916.1.39.5.0.1"
object  : extremeVMFTPServer               type : InetAddress
object  : extremeVMFTPAddrType             type : InetAddressType
object  : extremeVMFTPServerType           type : INTEGER
object  : extremeVMLastSynchStatus         type : INTEGER
object  : extremeVMVPPName                 type : DisplayString
object  : extremeVMVPPSynchType            type : VMVPPSynchType
extreme TrapsextremeVMVPPSyncFailed
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1153

extremeVplsStatusChange
## Description
This notification is generated to inform recepients of the state of the Vpls.
When all pseudowires in this Vpls are up or ready and the attachment circuit is up,
extremeVplsNotifStatusOperStatus is set to vplsOperStatusUp(1) in the notification.
When at least one pseudowire in this Vpls is up or ready and the attachment circuit is up,
extremeVplsNotifStatusOperStatus is set to vplsOperStatusDegraded(2) in the notification.
When all pseudowires in this Vpls are down or the attachment circuit is down,
extremeVplsNotifStatusOperStatus is set to vplsOperStatusDown(3) in the notification.
Once a notification has been sent with vplsOperStatusDegraded(2), no further notification will be sent
untill extremeVplsNotifStatusOperStatus transitions to vplsOperStatusUp(1) or vplsOperStatusDown(3).
Object ID
## 1.3.6.1.4.1.1916.1.37.0.5
Trap    : extremeVplsStatusChange
Objects : {  extremeVplsNotifConfigIndex, extremeVplsNotifConfigVpnId,
extremeVplsNotifConfigAdminStatus, extremeVplsNotifStatusOperStatus }
## OID     : "1.3.6.1.4.1.1916.1.37.0.5"
object  : extremeVplsNotifStatusOperStatus  type : INTEGER
object  : extremeVplsNotifConfigAdminStatus type : INTEGER
object  : extremeVplsNotifConfigVpnId       type : VPNIdOrZero
object  : extremeVplsNotifConfigIndex       type : Unsigned32
extremeVplsStatusChange
extreme Traps
154ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

IPv6 Traps
ipv6IfStateChange on page 156
The following topics are a catalog of the IPv6 trap messages in ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1155

ipv6IfStateChange
## Description
An ipv6IfStateChange notification signifies that there has been a change in the state of an ipv6
interface. This notification should be generated when the interface's operational status transitions to or
from the up(1) state.
Object ID
## 1.3.6.1.2.1.55.2.0.1
Trap    : ipv6IfStateChange
Objects : {  ipv6IfDescr, ipv6IfOperStatus }
## OID     : "1.3.6.1.2.1.55.2.0.1"
object  : ipv6IfOperStatus                 type : INTEGER
object  : ipv6IfDescr                      type : DisplayString
ipv6IfStateChangeIPv6 Traps
156ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

IS-IS Traps
isisAdjacencyChange on page 158
isisAreaMismatch on page 159
isisAttemptToExceedMaxSequence on page 160
isisAuthenticationFailure on page 161
isisAuthenticationTypeFailure on page 162
isisCorruptedLSPDetected on page 163
isisDatabaseOverload on page 164
isisIDLenMismatch on page 165
isisLSPTooLargeToPropagate on page 166
isisManualAddressDrops on page 167
isisMaxAreaAddressesMismatch on page 168
isisOriginatingLSPBufferSizeMismatch on page 169
isisOwnLSPPurge on page 170
isisProtocolsSupportedMismatch on page 171
isisRejectedAdjacency on page 172
isisSequenceNumberSkip on page 173
isisVersionSkew on page 174
The following topics are a catalog of the Intermediate System to Intermediate System (IS-IS) trap
messages in ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1
## 157

isisAdjacencyChange
## Description
A notification sent when an adjacency changes state, entering or leaving state up.
Object ID
## 1.3.6.1.3.37.2.0.17
Trap    : isisAdjacencyChange
Objects : {  isisSystemLevel, isisCircIfIndex, isisTrapLSPID, isisAdjState }
## OID     : "1.3.6.1.3.37.2.0.17"
object  : isisAdjState                     type : INTEGER
object  : isisTrapLSPID                    type : LinkStatePDUID
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
isisAdjacencyChangeIS-IS Traps
158ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

isisAreaMismatch
## Description
A notification sent when we receive a Hello PDU from an IS which does not share any area address. This
notification includes the header of the packet, which may help a network manager identify the source
of the confusion.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from what seem to be the same source. This decision is up to the agent to make, and may be
based on the circuit or on some MAC level information.
Object ID
## 1.3.6.1.3.37.2.0.12
Trap    : isisAreaMismatch
Objects : {  isisSystemInstance, isisSystemLevel, isisCircIfIndex, isisPDUFragment }
## OID     : "1.3.6.1.3.37.2.0.12"
object  : isisPDUFragment                  type : IsisPDUHeader
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
IS-IS Traps
isisAreaMismatch
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1159

isisAttemptToExceedMaxSequence
## Description
When the sequence number on an LSP we generate wraps the 32 bit sequence counter, we purge and
wait to re-announce this information. This otification describes that event. Since these should not be
generated rapidly, we generate an event each time this happens.
While the first 6 bytes of the LSPID are ours, the other two contain useful information.
Object ID
## 1.3.6.1.3.37.2.0.4
Trap    : isisAttemptToExceedMaxSequence
Objects : {  isisSystemInstance, isisSystemLevel, isisTrapLSPID }
## OID     : "1.3.6.1.3.37.2.0.4"
object  : isisTrapLSPID                    type : LinkStatePDUID
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
isisAttemptToExceedMaxSequenceIS-IS Traps
160ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

isisAuthenticationFailure
## Description
A notification sent when we receive a PDU with incorrect authentication information field. This
notification includes the header of the packet, which may help a network manager identify the source
of the confusion.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from what seem to be the same source.
Object ID
## 1.3.6.1.3.37.2.0.10
Trap    : isisAuthenticationFailure
Objects : {  isisSystemInstance, isisSystemLevel, isisCircIfIndex, isisPDUFragment }
## OID     : "1.3.6.1.3.37.2.0.10"
object  : isisPDUFragment                  type : IsisPDUHeader
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
IS-IS TrapsisisAuthenticationFailure
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1161

isisAuthenticationTypeFailure
## Description
A notification sent when we receive a PDU with the wrong authentication type field. This notification
includes the header of the packet, which may help a network manager identify the source of the
confusion.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from what seem to be the same source.
Object ID
## 1.3.6.1.3.37.2.0.9
Trap    : isisAuthenticationTypeFailure
Objects : {  isisSystemInstance, isisSystemLevel, isisCircIfIndex, isisPDUFragment }
## OID     : "1.3.6.1.3.37.2.0.9"
object  : isisPDUFragment                  type : IsisPDUHeader
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
isisAuthenticationTypeFailureIS-IS Traps
162ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

isisCorruptedLSPDetected
## Description
This notification is generated when we find that an LSP that was stored in memory has become
corrupted. The number of times this has been generated is counted by isisSysCorrLSPs. We forward an
LSP ID. We may have independent knowledge of the ID, but in some implementations there is a chance
that the ID itself will be corrupted.
Object ID
## 1.3.6.1.3.37.2.0.3
Trap    : isisCorruptedLSPDetected
Objects : {  isisSystemInstance, isisSystemLevel, isisTrapLSPID }
## OID     : "1.3.6.1.3.37.2.0.3"
object  : isisTrapLSPID                    type : LinkStatePDUID
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
IS-IS TrapsisisCorruptedLSPDetected
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1163

isisDatabaseOverload
## Description
This notification is generated when the system enters or leaves the Overload state. The number of times
this has be generated and cleared is kept track of by isisSysStatLSPDbaseOloads.
Object ID
## 1.3.6.1.3.37.2.0.1
Trap    : isisDatabaseOverload
Objects : {  isisSystemInstance, isisSystemLevel, isisSysLevelOverloadState }
## OID     : "1.3.6.1.3.37.2.0.1"
object  : isisSysLevelOverloadState        type : LevelState
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
isisDatabaseOverloadIS-IS Traps
164ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

isisIDLenMismatch
## Description
A notification sent when we receive a PDU with a different value of the System ID Length. This
notification includes the an index to identify the circuit where we saw the PDU and the header of the
PDU which may help a network manager identify the source of the confusion.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from what seem to be the same source. This decision is up to the agent to make, and may be
based on the circuit or on some MAC level information.
Object ID
## 1.3.6.1.3.37.2.0.5
Trap    : isisIDLenMismatch
Objects : {  isisSystemInstance, isisFieldLen, isisCircIfIndex, isisPDUFragment }
## OID     : "1.3.6.1.3.37.2.0.5"
object  : isisPDUFragment                  type : IsisPDUHeader
object  : isisCircIfIndex                  type : Integer32
object  : isisFieldLen                     type : Unsigned8TC
object  : isisSystemInstance               type : Unsigned32
IS-IS Traps
isisIDLenMismatch
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1165

isisLSPTooLargeToPropagate
## Description
A notification sent when we attempt to propagate an LSP which is larger than the dataLinkBlockSize for
a circuit.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from the same source.
Object ID
## 1.3.6.1.3.37.2.0.14
Trap    : isisLSPTooLargeToPropagate
Objects : {  isisSystemLevel, isisCircIfIndex, isisLSPSize, isisTrapLSPID }
## OID     : "1.3.6.1.3.37.2.0.14"
object  : isisTrapLSPID                    type : LinkStatePDUID
object  : isisLSPSize                      type : Integer32
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
isisLSPTooLargeToPropagateIS-IS Traps
166ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

isisManualAddressDrops
## Description
This notification is generated when one of the manual areaAddresses assigned to this system is ignored
when computing routes. The objectisisManAreaAddrExistState describes the area that has been
dropped.
The number of times this event has been generated is counted by isisSysManAddrDropFromAreas.
This notification is edge triggered, and should not be regenerated until an address that was used in the
previous computation has been dropped.
Object ID
## 1.3.6.1.3.37.2.0.2
Trap    : isisManualAddressDrops
Objects : {  isisSystemInstance, isisManAreaAddrExistState }
## OID     : "1.3.6.1.3.37.2.0.2"
object  : isisManAreaAddrExistState        type : RowStatus
object  : isisSystemInstance               type : Unsigned32
IS-IS Traps
isisManualAddressDrops
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1167

isisMaxAreaAddressesMismatch
## Description
A notification sent when we receive a PDU with a different value of the Maximum Area Addresses. This
notification includes the header of the packet, which may help a network manager identify the source
of the confusion.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from what seem to be the same source.
Object ID
## 1.3.6.1.3.37.2.0.6
Trap    : isisMaxAreaAddressesMismatch
Objects : {  isisSystemInstance, isisMaxAreaAddress, isisCircIfIndex, isisPDUFragment }
## OID     : "1.3.6.1.3.37.2.0.6"
object  : isisPDUFragment                  type : IsisPDUHeader
object  : isisCircIfIndex                  type : Integer32
object  : isisMaxAreaAddress               type : Unsigned8TC
object  : isisSystemInstance               type : Unsigned32
isisMaxAreaAddressesMismatchIS-IS Traps
168ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

isisOriginatingLSPBufferSizeMismatch
## Description
A notification sent when a Level 1 LSP or Level 2 LSP is received which is larger than the local value for
isisOriginatingBufferSize, or when an LSP is received containing the isisOriginatingBufferSize option
and the value in the PDU option field does not match the local value for isisOriginatingBufferSize. We
pass up the size from the option field or the size of the LSP that exceeds our configuration.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from the same source.
Object ID
## 1.3.6.1.3.37.2.0.15
Trap    : isisOriginatingLSPBufferSizeMismatch
Objects : {  isisSystemLevel, isisCircIfIndex, isisTrapLSPID, isisOriginatingBufferSize }
## OID     : "1.3.6.1.3.37.2.0.15"
object  : isisOriginatingBufferSize        type : Integer32
object  : isisTrapLSPID                    type : LinkStatePDUID
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
IS-IS Traps
isisOriginatingLSPBufferSizeMismatch
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1169

isisOwnLSPPurge
## Description
A notification sent when we receive a PDU with our systemID and zero age. This notification includes
the circuit Index if available, which may help a network manager identify the source of the confusion.
Object ID
## 1.3.6.1.3.37.2.0.7
Trap    : isisOwnLSPPurge
Objects : {  isisSystemInstance, isisSystemLevel, isisCircIfIndex, isisTrapLSPID }
## OID     : "1.3.6.1.3.37.2.0.7"
object  : isisTrapLSPID                    type : LinkStatePDUID
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
isisOwnLSPPurgeIS-IS Traps
170ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

isisProtocolsSupportedMismatch
## Description
A notification sent when a non-pseudonode segment 0 LSP is received that has no matching protocols
supported. This may be because the system does not generate the field, or because there are no
common elements. The list of protocols supported should be included in the notification: it may be
empty if the TLV is not supported, or if the TLV is empty.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from the same source.
Object ID
## 1.3.6.1.3.37.2.0.16
Trap    : isisProtocolsSupportedMismatch
Objects : {  isisSystemLevel, isisCircIfIndex, isisProtocolsSupported, isisTrapLSPID,
isisPDUFragment }
## OID     : "1.3.6.1.3.37.2.0.16"
object  : isisPDUFragment                  type : IsisPDUHeader
object  : isisTrapLSPID                    type : LinkStatePDUID
object  : isisProtocolsSupported           type : OctetString
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
IS-IS Traps
isisProtocolsSupportedMismatch
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1171

isisRejectedAdjacency
## Description
A notification sent when we receive a Hello PDU from an IS, but do not establish an adjacency for some
reason.
This should be an edge-triggered notification. We should not send a second notification aboutPDUs
received from the same source.
Object ID
## 1.3.6.1.3.37.2.0.13
Trap    : isisRejectedAdjacency
Objects : {  isisSystemInstance, isisSystemLevel, isisCircIfIndex, isisPDUFragment }
## OID     : "1.3.6.1.3.37.2.0.13"
object  : isisPDUFragment                  type : IsisPDUHeader
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
isisRejectedAdjacencyIS-IS Traps
172ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

isisSequenceNumberSkip
## Description
When we receive an LSP with out System ID and different contents, we may need to reissue the LSP
with a higher sequence number.
We send this notification if we need to increase the sequence number by more than one. If two
Intermediate Systems are configured with the same System ID, this notification will fire.
Object ID
## 1.3.6.1.3.37.2.0.8
Trap    : isisSequenceNumberSkip
Objects : {  isisSystemInstance, isisSystemLevel, isisCircIfIndex, isisTrapLSPID }
## OID     : "1.3.6.1.3.37.2.0.8"
object  : isisTrapLSPID                    type : LinkStatePDUID
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
IS-IS TrapsisisSequenceNumberSkip
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1173

isisVersionSkew
## Description
A notification sent when we receive a Hello PDU from an IS running a different version of the protocol.
This notification includes the header of the packet, which may help a network manager identify the
source of the confusion.
This should be an edge-triggered notification. We should not send a second notification about PDUs
received from what seem to be the same source. This decision is up to the agent to make, and may be
based on the circuit or on some MAC level information.
Object ID
## 1.3.6.1.3.37.2.0.11
Trap    : isisVersionSkew
Objects : {  isisSystemInstance, isisSystemLevel, isisCircIfIndex, isisProtocolVersion,
isisPDUFragment }
## OID     : "1.3.6.1.3.37.2.0.11"
object  : isisPDUFragment                  type : IsisPDUHeader
object  : isisProtocolVersion              type : Unsigned8TC
object  : isisCircIfIndex                  type : Integer32
object  : isisSystemLevel                  type : ISLevel
object  : isisSystemInstance               type : Unsigned32
isisVersionSkew
IS-IS Traps
174ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

LLDP Traps
lldpRemTablesChange on page 176
lldpXMedTopologyChangeDetected on page 177
The following topics are a catalog of the Link Layer Discovery Protocol (LLDP) trap messages in
ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1175

lldpRemTablesChange
## Description
A lldpRemTablesChange notification is sent when the value of lldpStatsRemTableLastChangeTime
changes. It can be utilized by an NMS to trigger LLDP remote systems table maintenance polls.
Note that transmission of lldpRemTablesChange notifications are throttled by the agent, as specified by
the 'lldpNotificationInterval' object.
Object ID
## 1.0.8802.1.1.2.0.0.1
Trap    : lldpRemTablesChange
Objects : {  lldpStatsRemTablesInserts, lldpStatsRemTablesDeletes,
lldpStatsRemTablesDrops, lldpStatsRemTablesAgeouts }
## OID     : "1.0.8802.1.1.2.0.0.1"
object  : lldpStatsRemTablesAgeouts        type : ZeroBasedCounter32
object  : lldpStatsRemTablesDrops          type : ZeroBasedCounter32
object  : lldpStatsRemTablesDeletes        type : ZeroBasedCounter32
object  : lldpStatsRemTablesInserts        type : ZeroBasedCounter32
lldpRemTablesChangeLLDP Traps
176ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

lldpXMedTopologyChangeDetected
## Description
A notification generated by the local device sensing a change in the topology that indicates that a new
remote device attached to a local port, or a remote device disconnected or moved from one port to
another.
Object ID
## 1.0.8802.1.1.2.1.5.4795.0.1
Trap    : lldpXMedTopologyChangeDetected
Objects : {  lldpRemChassisIdSubtype, lldpRemChassisId, lldpXMedRemDeviceClass }
## OID     : "1.0.8802.1.1.2.1.5.4795.0.1"
object  : lldpXMedRemDeviceClass           type : LldpXMedDeviceClass
object  : lldpRemChassisId                 type : LldpChassisId
object  : lldpRemChassisIdSubtype          type : LldpChassisIdSubtype
LLDP TrapslldpXMedTopologyChangeDetected
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1177

MPLS Traps
mplsL3VpnNumVrfRouteMaxThreshCleared on page 179
mplsL3VpnNumVrfSecIllglLblThrshExcd on page 180
mplsL3VpnVrfDown on page 181
mplsL3VpnVrfNumVrfRouteMaxThreshExceeded on page 182
mplsL3VpnVrfRouteMidThreshExceeded on page 183
mplsL3VpnVrfUp on page 184
mplsLdpInitSessionThresholdExceeded on page 185
mplsLdpPathVectorLimitMismatch on page 186
mplsLdpSessionDown on page 187
mplsLdpSessionUp on page 188
mplsTunnelDown on page 189
mplsTunnelReoptimized on page 190
mplsTunnelRerouted on page 191
mplsTunnelUp on page 192
pwDeleted on page 193
pwDown on page 194
pwUp on page 195
The following topics are a catalog of the Multiprotocol Label Switching (MPLS) trap messages in
ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
## 178
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mplsL3VpnNumVrfRouteMaxThreshCleared
## Description
This notification is generated only after the number of routes contained by the specified VRF exceeds or
attempts to exceed the maximum allowed value as indicated by mplsVrfMaxRouteThreshold, and then
falls below this value. The emission of this notification informs the operator that the error condition has
been cleared without the operator having to query the device.
Note that mplsL3VpnVrfConfRteMxThrshTime denotes the interval at which the
mplsNumVrfRouteMaxThreshExceeded notification will be reissued after the maximum value has been
exceeded (or reached if mplsL3VpnVrfConfMaxRoutes and mplsL3VpnVrfConfHighRteThresh are equal)
and the initial notification has been issued. Therefore, the generation of this notification should also be
emitted with this same frequency (assuming that the error condition is cleared). Specifically, if the error
condition is reached and cleared several times during the period of time specified in
mplsL3VpnVrfConfRteMxThrshTime, only a single notification will be issued to indicate the first instance
of the error condition as well as the first time the error condition is cleared. This behavior is intended to
prevent continuous generation of notifications by an agent in the event that routes are continually
added and removed to/from a VRF after it has reached its maximum value. The default value is 0. If this
value is set to 0, the agent should issue a notification whenever the maximum threshold has been
cleared.
Object ID
## 1.3.6.1.2.1.10.166.11.0.6
Trap    : mplsL3VpnNumVrfRouteMaxThreshCleared
Objects : {  mplsL3VpnVrfPerfCurrNumRoutes, mplsL3VpnVrfConfHighRteThresh }
## OID     : "1.3.6.1.2.1.10.166.11.0.6"
object  : mplsL3VpnVrfConfHighRteThresh    type : Unsigned32
object  : mplsL3VpnVrfPerfCurrNumRoutes    type : Gauge32
MPLS Traps
mplsL3VpnNumVrfRouteMaxThreshCleared
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1179

mplsL3VpnNumVrfSecIllglLblThrshExcd
## Description
This notification is generated when the number of illegal label violations on a VRF as indicated by
mplsL3VpnVrfSecIllegalLblVltns has exceeded mplsL3VpnIllLblRcvThrsh. The threshold is not included
in the varbind here because the value ofmplsL3VpnVrfSecIllegalLblVltns should be one greater than the
threshold at the time this notification is issued.
Object ID
## 1.3.6.1.2.1.10.166.11.0.5
Trap    : mplsL3VpnNumVrfSecIllglLblThrshExcd
Objects : {  mplsL3VpnVrfSecIllegalLblVltns }
## OID     : "1.3.6.1.2.1.10.166.11.0.5"
object  : mplsL3VpnVrfSecIllegalLblVltns   type : Counter32
mplsL3VpnNumVrfSecIllglLblThrshExcdMPLS Traps
180ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mplsL3VpnVrfDown
## Description
This notification is generated when:
One interface is associated with this VRF, and the ifOperStatus of this interface changes from up(1)
to down(2).
b. Multiple interfaces are associated with this VRF, and the ifOperStatus of all except one of these
interfaces is equal to up(1), and the ifOperStatus of that interface changes from up(1) to down(2).
c. The last interface with ifOperStatus equal to up(1)is disassociated from a VRF.
Object ID
## 1.3.6.1.2.1.10.166.11.0.2
Trap    : mplsL3VpnVrfDown
Objects : {  mplsL3VpnIfConfRowStatus, mplsL3VpnVrfOperStatus }
## OID     : "1.3.6.1.2.1.10.166.11.0.2"
object  : mplsL3VpnVrfOperStatus           type : INTEGER
object  : mplsL3VpnIfConfRowStatus         type : RowStatus
MPLS TrapsmplsL3VpnVrfDown
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1181

mplsL3VpnVrfNumVrfRouteMaxThreshExceeded
## Description
This notification is generated when the number of routes contained by the specified VRF exceeds or
attempts to exceed the maximum allowed value as indicated by mplsL3VpnVrfMaxRouteThreshold. In
cases where mplsL3VpnVrfConfHighRteThresh is set to the same value as
mplsL3VpnVrfConfMaxRoutes, mplsL3VpnVrfConfHighRteThresh need not be exceeded; rather, just
reached for this notification to be issued.
Object ID
## 1.3.6.1.2.1.10.166.11.0.4
Trap    : mplsL3VpnVrfNumVrfRouteMaxThreshExceeded
Objects : {  mplsL3VpnVrfPerfCurrNumRoutes, mplsL3VpnVrfConfHighRteThresh }
## OID     : "1.3.6.1.2.1.10.166.11.0.4"
object  : mplsL3VpnVrfConfHighRteThresh    type : Unsigned32
object  : mplsL3VpnVrfPerfCurrNumRoutes    type : Gauge32
mplsL3VpnVrfNumVrfRouteMaxThreshExceededMPLS Traps
182ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mplsL3VpnVrfRouteMidThreshExceeded
## Description
This notification is generated when the number of routes contained by the specified VRF exceeds the
value indicated by mplsL3VpnVrfMidRouteThreshold. A single notification MUST be generated when
this threshold is exceeded, and no other notifications of this type should be issued until the value of
mplsL3VpnVrfPerfCurrNumRoutes has fallen below that of mplsL3VpnVrfConfMidRteThresh.
Object ID
## 1.3.6.1.2.1.10.166.11.0.3
Trap    : mplsL3VpnVrfRouteMidThreshExceeded
Objects : {  mplsL3VpnVrfPerfCurrNumRoutes, mplsL3VpnVrfConfMidRteThresh }
## OID     : "1.3.6.1.2.1.10.166.11.0.3"
object  : mplsL3VpnVrfConfMidRteThresh     type : Unsigned32
object  : mplsL3VpnVrfPerfCurrNumRoutes    type : Gauge32
MPLS TrapsmplsL3VpnVrfRouteMidThreshExceeded
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1183

mplsL3VpnVrfUp
## Description
This notification is generated when:
a. No interface is associated with this VRF, and the first (and only first) interface associated with it
has its ifOperStatus change to up(1).
b. One interface is associated with this VRF, and the ifOperStatus of this interface changes to up(1).
c. Multiple interfaces are associated with this VRF, and the ifOperStatus of all interfaces is down(2),
and the first of those interfaces has its ifOperStatus change to up(1).
Object ID
## 1.3.6.1.2.1.10.166.11.0.1
Trap    : mplsL3VpnVrfUp
Objects : {  mplsL3VpnIfConfRowStatus, mplsL3VpnVrfOperStatus }
## OID     : "1.3.6.1.2.1.10.166.11.0.1"
object  : mplsL3VpnVrfOperStatus           type : INTEGER
object  : mplsL3VpnIfConfRowStatus         type : RowStatus
mplsL3VpnVrfUpMPLS Traps
184ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mplsLdpInitSessionThresholdExceeded
## Description
This notification is generated when the value of the 'mplsLdpEntityInitSessionThreshold' object is not
zero, and the number of Session Initialization messages exceeds the value of the
'mplsLdpEntityInitSessionThreshold' object.
Object ID
## 1.3.6.1.2.1.10.166.4.0.1
Trap    : mplsLdpInitSessionThresholdExceeded
Objects : {  mplsLdpEntityInitSessionThreshold }
## OID     : "1.3.6.1.2.1.10.166.4.0.1"
object  : mplsLdpEntityInitSessionThreshold type : Integer32
MPLS TrapsmplsLdpInitSessionThresholdExceeded
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1185

mplsLdpPathVectorLimitMismatch
## Description
This notification is sent when the 'mplsLdpEntityPathVectorLimit' does NOT match the value of the
'mplsLdpPeerPathVectorLimit' for a specific entity.
Object ID
## 1.3.6.1.2.1.10.166.4.0.2
Trap    : mplsLdpPathVectorLimitMismatch
Objects : {  mplsLdpEntityPathVectorLimit, mplsLdpPeerPathVectorLimit }
## OID     : "1.3.6.1.2.1.10.166.4.0.2"
object  : mplsLdpPeerPathVectorLimit       type : Integer32
object  : mplsLdpEntityPathVectorLimit     type : Integer32
mplsLdpPathVectorLimitMismatchMPLS Traps
186ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mplsLdpSessionDown
## Description
This notification is sent when the value of 'mplsLdpSessionState' leaves the 'operational(5)' state.
Object ID
## 1.3.6.1.2.1.10.166.4.0.4
Trap    : mplsLdpSessionDown
Objects : {  mplsLdpSessionState, mplsLdpSessionDiscontinuityTime,
mplsLdpSessionStatsUnknownMesTypeErrors, mplsLdpSessionStatsUnknownTlvErrors }
## OID     : "1.3.6.1.2.1.10.166.4.0.4"
object  : mplsLdpSessionStatsUnknownTlvErrors     type : Counter32
object  : mplsLdpSessionStatsUnknownMesTypeErrors type : Counter32
object  : mplsLdpSessionDiscontinuityTime         type : TimeStamp
object  : mplsLdpSessionState                     type : INTEGER
MPLS TrapsmplsLdpSessionDown
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1187

mplsLdpSessionUp
## Description
This notification is sent when the value of 'mplsLdpSessionState' enters the 'operational(5)' state.
Object ID
## 1.3.6.1.2.1.10.166.4.0.3
Trap    : mplsLdpSessionUp
Objects : {  mplsLdpSessionState, mplsLdpSessionDiscontinuityTime,
mplsLdpSessionStatsUnknownMesTypeErrors, mplsLdpSessionStatsUnknownTlvErrors }
## OID     : "1.3.6.1.2.1.10.166.4.0.3"
object  : mplsLdpSessionStatsUnknownTlvErrors     type : Counter32
object  : mplsLdpSessionStatsUnknownMesTypeErrors type : Counter32
object  : mplsLdpSessionDiscontinuityTime         type : TimeStamp
object  : mplsLdpSessionState                     type : INTEGER
mplsLdpSessionUpMPLS Traps
188ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mplsTunnelDown
## Description
This notification is generated when a mplsTunnelOperStatus object for one of the configured tunnels is
about to enter the down state from some other state (but not from the notPresent state). This other
state is indicated by the included value of mplsTunnelOperStatus.
Object ID
## 1.3.6.1.2.1.10.166.3.0.2
Trap    : mplsTunnelDown
Objects : {  mplsTunnelAdminStatus, mplsTunnelOperStatus }
## OID     : "1.3.6.1.2.1.10.166.3.0.2"
object  : mplsTunnelOperStatus             type : INTEGER
object  : mplsTunnelAdminStatus            type : INTEGER
MPLS TrapsmplsTunnelDown
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1189

mplsTunnelReoptimized
## Description
This notification is generated when a tunnel is reoptimized. If the mplsTunnelARHopTable is used, then
this tunnel instance's entry in the mplsTunnelARHopTable MAY contain the new path for this tunnel
some time after this trap is issued by the agent.
Object ID
## 1.3.6.1.2.1.10.166.3.0.4
Trap    : mplsTunnelReoptimized
Objects : {  mplsTunnelAdminStatus, mplsTunnelOperStatus }
## OID     : "1.3.6.1.2.1.10.166.3.0.4"
object  : mplsTunnelOperStatus             type : INTEGER
object  : mplsTunnelAdminStatus            type : INTEGER
mplsTunnelReoptimizedMPLS Traps
190ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

mplsTunnelRerouted
## Description
This notification is generated when a tunnel is rerouted. If the mplsTunnelARHopTable is used, then this
tunnel instance's entry in the mplsTunnelARHopTable MAY contain the new path for this tunnel some
time after this trap is issued by the agent.
Object ID
## 1.3.6.1.2.1.10.166.3.0.3
Trap    : mplsTunnelRerouted
Objects : {  mplsTunnelAdminStatus, mplsTunnelOperStatus }
## OID     : "1.3.6.1.2.1.10.166.3.0.3"
object  : mplsTunnelOperStatus             type : INTEGER
object  : mplsTunnelAdminStatus            type : INTEGER
MPLS TrapsmplsTunnelRerouted
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1191

mplsTunnelUp
## Description
This notification is generated when a mplsTunnelOperStatus object for one of the configured tunnels is
about to leave the down state and transition into some other state (but not into the notPresent state).
This other state is indicated by the included value of mplsTunnelOperStatus.
Object ID
## 1.3.6.1.2.1.10.166.3.0.1
Trap    : mplsTunnelUp
Objects : {  mplsTunnelAdminStatus, mplsTunnelOperStatus }
## OID     : "1.3.6.1.2.1.10.166.3.0.1"
object  : mplsTunnelOperStatus             type : INTEGER
object  : mplsTunnelAdminStatus            type : INTEGER
mplsTunnelUpMPLS Traps
192ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

pwDeleted
## Description
This notification is generated when the PW has been deleted, i.e., when the pwRowStatus has been set
to destroy(6) or the PW has been deleted by a non-MIB application or due to an auto-discovery
process.
Object ID
## 1.3.6.1.2.1.10.246.0.3
Trap    : pwDeleted
Objects : {  pwType, pwID, pwPeerAddrType, pwPeerAddr }
## OID     : "1.3.6.1.2.1.10.246.0.3"
object  : pwPeerAddr                       type : InetAddress
object  : pwPeerAddrType                   type : InetAddressType
object  : pwID                             type : PwIDType
object  : pwType                           type : IANAPwTypeTC
MPLS TrapspwDeleted
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1193

pwDown
## Description
This notification is generated when the pwOperStatus object for one or more contiguous entries in the
pwTable are about to enter the down(2) or lowerLayerDown(6) state from any other state, except for
transition from the notPresent(5) state. For the purpose of deciding when these notifications occur, the
lowerLayerDown(6) state and the down(2) state are considered to be equivalent; i.e., there is no
notification on transition from lowerLayerDown(6) into down(2), and there is a trap on transition from
any other state except down(2) (and notPresent) into lowerLayerDown(6).
The included values of pwOperStatus MUST each be equal to down(2) or lowerLayerDown(6). The two
instances of pwOperStatus in this notification indicate the range of indexes that are affected. Note that
all the indexes of the two ends of the range can be derived from the instance identifiers of these two
objects. For cases where a contiguous range of cross-connects have transitioned into the down(2) and
lowerLayerDown(6) states at roughly the same time, the device SHOULD issue a single notification for
each range of contiguous indexes in an effort to minimize the emission of a large number of
notifications. If a notification has to be issued for just a single cross-connect entry, then the instance
identifier (and values) of the two pwOperStatus objects MUST be identical.
Object ID
## 1.3.6.1.2.1.10.246.0.1
Trap    : pwDown
Objects : {  pwOperStatus }
## OID     : "1.3.6.1.2.1.10.246.0.1"
object  : pwOperStatus                     type : PwOperStatusTC
pwDown
MPLS Traps
194ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

pwUp
## Description
This notification is generated when the pwOperStatus object for one or more contiguous entries in the
pwTable are about to enter the up(1) state from some other state except the notPresent(5) state and
given that the pwDown notification been issued for these entries. The included values of pwOperStatus
MUST both be set equal to this new state (i.e., up(1)). The two instances of pwOperStatus in this
notification indicate the range of indexes that are affected. Note that all the indexes of the two ends of
the range can be derived from the instance identifiers of these two objects. For cases where a
contiguous range of cross-connects have transitioned into the up(1) state at roughly the same time, the
device SHOULD issue a single notification for each range of contiguous indexes in an effort to minimize
the emission of a large number of notifications. If a notification has to be issued for just a single cross-
connect entry, then the instance identifier (and values) of the two pwOperStatus objects MUST be
identical.
Object ID
## 1.3.6.1.2.1.10.246.0.2
Trap    : pwUp
Objects : {  pwOperStatus }
## OID     : "1.3.6.1.2.1.10.246.0.2"
object  : pwOperStatus                     type : PwOperStatusTC
MPLS Traps
pwUp
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1195

MSDP Traps
msdpBackwardTransition on page 197
msdpEstablished on page 198
The following topics are a catalog of the Multicast Source Discovery Protocol (MSDP) trap messages in
ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
196ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

msdpBackwardTransition
## Description
The MSDPBackwardTransition Event is generated when the MSDP FSM moves from a higher-numbered
state to a lower-numbered state.
Object ID
## 1.3.6.1.3.92.1.1.0.2
Trap    : msdpBackwardTransition
Objects : {  msdpPeerState }
## OID     : "1.3.6.1.3.92.1.1.0.2"
object  : msdpPeerState                    type : INTEGER
MSDP TrapsmsdpBackwardTransition
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1197

msdpEstablished
## Description
The MSDP Established event is generated when the MSDP FSM enters the ESTABLISHED state.
Object ID
## 1.3.6.1.3.92.1.1.0.1
Trap    : msdpEstablished
Objects : {  msdpPeerFsmEstablishedTransitions }
## OID     : "1.3.6.1.3.92.1.1.0.1"
object  : msdpPeerFsmEstablishedTransitions type : Counter32
msdpEstablishedMSDP Traps
198ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

ONEPolicy Traps
etsysPolicyRulePortHitNotification on page 200
The following topics are a catalog of the ONEPolicy trap messages in ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1199

etsysPolicyRulePortHitNotification
## Description
This notification indicates that a policy rule has matched network traffic on a particular port. Port
number zero is reserved to mean any port.
Object ID
## 1.3.6.1.4.1.5624.1.2.6.0.1
Trap    : etsysPolicyRulePortHitNotification
Objects : {  ifName, ifAlias, etsysPolicyRulePortHit, etsysPolicyProfileName }
## OID     : "1.3.6.1.4.1.5624.1.2.6.0.1"
object  : ifName                           type : DisplayString
object  : ifAlias                          type : DisplayString
object  : etsysPolicyRulePortHit           type : TruthValue
object  : etsysPolicyProfileName           type : SnmpAdminString
etsysPolicyRulePortHitNotificationONEPolicy Traps
200ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

OSPF Traps
ospfIfAuthFailure on page 202
ospfIfConfigError on page 203
ospfIfRxBadPacket on page 204
ospfIfStateChange on page 205
ospfLsdbApproachingOverflow on page 206
ospfLsdbOverflow on page 207
ospfMaxAgeLsa on page 208
ospfNbrStateChange on page 209
ospfOriginateLsa on page 210
ospfTxRetransmit on page 211
ospfVirtIfAuthFailure on page 212
ospfVirtIfConfigError on page 213
ospfVirtNbrStateChange on page 214
ospfVirtIfRxBadPacket on page 215
ospfVirtIfTxRetransmit on page 216
The following topics are a catalog of the Open Shortest Path First (OSPF) trap messages in
ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1
## 201

ospfIfAuthFailure
## Description
An ospfIfAuthFailure trap signifies that a packet has been received on a non-virtual interface from a
router whose authentication key or authentication type conflicts with this router's authentication key or
authentication type.
Object ID
## 1.3.6.1.2.1.14.16.2.6
Trap    : ospfIfAuthFailure
Objects : {  ospfRouterId, ospfIfIpAddress, ospfAddressLessIf, ospfPacketSrc,
ospfConfigErrorType, ospfPacketType }
## OID     : "1.3.6.1.2.1.14.16.2.6"
object  : ospfPacketType                   type : INTEGER
object  : ospfConfigErrorType              type : INTEGER
object  : ospfPacketSrc                    type : IpAddress
object  : ospfAddressLessIf                type : Integer32
object  : ospfIfIpAddress                  type : IpAddress
object  : ospfRouterId                     type : RouterID
ospfIfAuthFailureOSPF Traps
202ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

ospfIfConfigError
## Description
Object ID
## 1.3.6.1.2.1.14.16.2.4
Trap    : ospfIfConfigError
Objects : {  ospfRouterId, ospfIfIpAddress, ospfAddressLessIf, ospfPacketSrc,
ospfConfigErrorType, ospfPacketType }
## OID     : "1.3.6.1.2.1.14.16.2.4"
object  : ospfPacketType                   type : INTEGER
object  : ospfConfigErrorType              type : INTEGER
object  : ospfPacketSrc                    type : IpAddress
object  : ospfAddressLessIf                type : Integer32
object  : ospfIfIpAddress                  type : IpAddress
object  : ospfRouterId                     type : RouterID
OSPF TrapsospfIfConfigError
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1203

ospfIfRxBadPacket
## Description
An ospfIfRxBadPacket trap signifies that an OSPF packet has been received on a non-virtual interface
that cannot be parsed.
Object ID
## 1.3.6.1.2.1.14.16.2.8
Trap    : ospfIfRxBadPacket
Objects : {  ospfRouterId, ospfIfIpAddress, ospfAddressLessIf, ospfPacketSrc,
ospfPacketType }
## OID     : "1.3.6.1.2.1.14.16.2.8"
object  : ospfPacketType                   type : INTEGER
object  : ospfPacketSrc                    type : IpAddress
object  : ospfAddressLessIf                type : Integer32
object  : ospfIfIpAddress                  type : IpAddress
object  : ospfRouterId                     type : RouterID
ospfIfRxBadPacketOSPF Traps
204ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

ospfIfStateChange
## Description
An ospfIfStateChange trap signifies that there has been a change in the state of a non-virtual OSPF
interface. This trap should be generated when the interface state regresses (e.g., goes from Dr to Down)
or progresses to a terminal state (i.e., Point-to-Point, DR Other, Dr, or Backup).
Object ID
## 1.3.6.1.2.1.14.16.2.16
Trap    : ospfIfStateChange
Objects : {  ospfRouterId, ospfIfIpAddress, ospfAddressLessIf, ospfIfState }
## OID     : "1.3.6.1.2.1.14.16.2.16"
object  : ospfIfState                      type : INTEGER
object  : ospfAddressLessIf                type : Integer32
object  : ospfIfIpAddress                  type : IpAddress
object  : ospfRouterId                     type : RouterID
OSPF TrapsospfIfStateChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1205

ospfLsdbApproachingOverflow
## Description
An ospfLsdbApproachingOverflow trap signifies that the number of LSAs in the router's link state
database has exceeded ninety percent of ospfExtLsdbLimit.
Object ID
## 1.3.6.1.2.1.14.16.2.15
Trap    : ospfLsdbApproachingOverflow
Objects : {  ospfRouterId, ospfExtLsdbLimit }
## OID     : "1.3.6.1.2.1.14.16.2.15"
object  : ospfExtLsdbLimit                 type : Integer32
object  : ospfRouterId                     type : RouterID
ospfLsdbApproachingOverflowOSPF Traps
206ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

ospfLsdbOverflow
## Description
An ospfLsdbOverflow trap signifies that the number of LSAs in the router's link state database has
exceeded ospfExtLsdbLimit.
Object ID
## 1.3.6.1.2.1.14.16.2.14
Trap    : ospfLsdbOverflow
Objects : {  ospfRouterId, ospfExtLsdbLimit }
## OID     : "1.3.6.1.2.1.14.16.2.14"
object  : ospfExtLsdbLimit                 type : Integer32
object  : ospfRouterId                     type : RouterID
OSPF TrapsospfLsdbOverflow
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1207

ospfMaxAgeLsa
## Description
An ospfMaxAgeLsa trap signifies that one of the LSAs in the router's link state database has aged to
MaxAge.
Object ID
## 1.3.6.1.2.1.14.16.2.13
Trap    : ospfMaxAgeLsa
Objects : {  ospfRouterId, ospfLsdbAreaId, ospfLsdbType, ospfLsdbLsid, ospfLsdbRouterId }
## OID     : "1.3.6.1.2.1.14.16.2.13"
object  : ospfLsdbRouterId                 type : RouterID
object  : ospfLsdbLsid                     type : IpAddress
object  : ospfLsdbType                     type : INTEGER
object  : ospfLsdbAreaId                   type : AreaID
object  : ospfRouterId                     type : RouterID
ospfMaxAgeLsaOSPF Traps
208ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

ospfNbrStateChange
## Description
An ospfNbrStateChange trap signifies that there has been a change in the state of a non-virtual OSPF
neighbor. This trap should be generated when the neighbor state regresses (e.g., goes from Attempt or
Full to 1-Way or Down) or progresses to a terminal state (e.g., 2-Way or Full). When an neighbor
transitions from or to Full on non-broadcast multi-access and broadcast networks, the trap should be
generated by the designated router. A designated router transitioning to Down will be noted by
ospfIfStateChange.
Object ID
## 1.3.6.1.2.1.14.16.2.2
Trap    : ospfNbrStateChange
Objects : {  ospfRouterId, ospfNbrIpAddr, ospfNbrAddressLessIndex, ospfNbrRtrId,
ospfNbrState }
## OID     : "1.3.6.1.2.1.14.16.2.2"
object  : ospfNbrState                     type : INTEGER
object  : ospfNbrRtrId                     type : RouterID
object  : ospfNbrAddressLessIndex          type : InterfaceIndex
object  : ospfNbrIpAddr                    type : IpAddress
object  : ospfRouterId                     type : RouterID
OSPF Traps
ospfNbrStateChange
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1209

ospfOriginateLsa
## Description
An ospfOriginateLsa trap signifies that a new LSA has been originated by this router. This trap should
not be invoked for simple refreshes of LSAs (which happens every 30 minutes), but instead will only be
invoked when an LSA is (re)originated due to a topology change. Additionally, this trap does not include
LSAs that are being flushed because they have reached MaxAge.
Object ID
## 1.3.6.1.2.1.14.16.2.12
Trap    : ospfOriginateLsa
Objects : {  ospfRouterId, ospfLsdbAreaId, ospfLsdbType, ospfLsdbLsid, ospfLsdbRouterId }
## OID     : "1.3.6.1.2.1.14.16.2.12"
object  : ospfLsdbRouterId                 type : RouterID
object  : ospfLsdbLsid                     type : IpAddress
object  : ospfLsdbType                     type : INTEGER
object  : ospfLsdbAreaId                   type : AreaID
object  : ospfRouterId                     type : RouterID
ospfOriginateLsaOSPF Traps
210ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

ospfTxRetransmit
## Description
An ospfTxRetransmit trap signifies than an OSPF packet has been retransmitted on a non-virtual
interface. All packets that may be retransmitted are associated with an LSDB entry. The LS type, LS ID,
and Router ID are used to identify the LSDB entry.
Object ID
## 1.3.6.1.2.1.14.16.2.10
Trap    : ospfTxRetransmit
Objects : {  ospfRouterId, ospfIfIpAddress, ospfAddressLessIf, ospfNbrRtrId,
ospfPacketType, ospfLsdbType, ospfLsdbLsid, ospfLsdbRouterId }
## OID     : "1.3.6.1.2.1.14.16.2.10"
object  : ospfLsdbRouterId                 type : RouterID
object  : ospfLsdbLsid                     type : IpAddress
object  : ospfLsdbType                     type : INTEGER
object  : ospfPacketType                   type : INTEGER
object  : ospfNbrRtrId                     type : RouterID
object  : ospfAddressLessIf                type : Integer32
object  : ospfIfIpAddress                  type : IpAddress
object  : ospfRouterId                     type : RouterID
OSPF Traps
ospfTxRetransmit
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1211

ospfVirtIfAuthFailure
## Description
An ospfVirtIfAuthFailure trap signifies that a packet has been received on a virtual interface from a
router whose authentication key or authentication type conflicts with this router's authentication key or
authentication type.
Object ID
## 1.3.6.1.2.1.14.16.2.7
Trap    : ospfVirtIfAuthFailure
Objects : {  ospfRouterId, ospfVirtIfAreaId, ospfVirtIfNeighbor, ospfConfigErrorType,
ospfPacketType }
## OID     : "1.3.6.1.2.1.14.16.2.7"
object  : ospfPacketType                   type : INTEGER
object  : ospfConfigErrorType              type : INTEGER
object  : ospfVirtIfNeighbor               type : RouterID
object  : ospfVirtIfAreaId                 type : AreaID
object  : ospfRouterId                     type : RouterID
ospfVirtIfAuthFailureOSPF Traps
212ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

ospfVirtIfConfigError
## Description
An ospfVirtIfConfigError trap signifies that a packet has been received on a virtual interface from a
router whose configuration parameters conflict with this router's configuration parameters. Note that
the event optionMismatch should cause a trap only if it prevents an adjacency from forming.
Object ID
## 1.3.6.1.2.1.14.16.2.5
Trap    : ospfVirtIfConfigError
Objects : {  ospfRouterId, ospfVirtIfAreaId, ospfVirtIfNeighbor, ospfConfigErrorType,
ospfPacketType }
## OID     : "1.3.6.1.2.1.14.16.2.5"
object  : ospfPacketType                   type : INTEGER
object  : ospfConfigErrorType              type : INTEGER
object  : ospfVirtIfNeighbor               type : RouterID
object  : ospfVirtIfAreaId                 type : AreaID
object  : ospfRouterId                     type : RouterID
OSPF TrapsospfVirtIfConfigError
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1213

ospfVirtNbrStateChange
## Description
An ospfVirtNbrStateChange trap signifies that there has been a change in the state of an OSPF virtual
neighbor. This trap should be generated when the neighbor state regresses (e.g., goes from Attempt or
Full to 1-Way or Down) or progresses to a terminal state (e.g., Full).
Object ID
## 1.3.6.1.2.1.14.16.2.3
Trap    : ospfVirtNbrStateChange
Objects : {  ospfRouterId, ospfVirtNbrArea, ospfVirtNbrRtrId, ospfVirtNbrState }
## OID     : "1.3.6.1.2.1.14.16.2.3"
object  : ospfVirtNbrState                 type : INTEGER
object  : ospfVirtNbrRtrId                 type : RouterID
object  : ospfVirtNbrArea                  type : AreaID
object  : ospfRouterId                     type : RouterID
ospfVirtNbrStateChangeOSPF Traps
214ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

ospfVirtIfRxBadPacket
## Description
An ospfVirtIfRxBadPacket trap signifies that an OSPF packet has been received on a virtual interface
that cannot be parsed.
Object ID
## 1.3.6.1.2.1.14.16.2.9
Trap    : ospfVirtIfRxBadPacket
Objects : {  ospfRouterId, ospfVirtIfAreaId, ospfVirtIfNeighbor, ospfPacketType }
## OID     : "1.3.6.1.2.1.14.16.2.9"
object  : ospfPacketType                   type : INTEGER
object  : ospfVirtIfNeighbor               type : RouterID
object  : ospfVirtIfAreaId                 type : AreaID
object  : ospfRouterId                     type : RouterID
OSPF TrapsospfVirtIfRxBadPacket
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1215

ospfVirtIfTxRetransmit
## Description
An ospfVirtIfTxRetransmit trap signifies than an OSPF packet has been retransmitted on a virtual
interface. All packets that may be retransmitted are associated with an LSDB entry. The LS type, LS ID,
and Router ID are used to identify the LSDB entry.
Object ID
## 1.3.6.1.2.1.14.16.2.11
Trap    : ospfVirtIfTxRetransmit
Objects : {  ospfRouterId, ospfVirtIfAreaId, ospfVirtIfNeighbor, ospfPacketType,
ospfLsdbType, ospfLsdbLsid, ospfLsdbRouterId }
## OID     : "1.3.6.1.2.1.14.16.2.11"
object  : ospfLsdbRouterId                 type : RouterID
object  : ospfLsdbLsid                     type : IpAddress
object  : ospfLsdbType                     type : INTEGER
object  : ospfPacketType                   type : INTEGER
object  : ospfVirtIfNeighbor               type : RouterID
object  : ospfVirtIfAreaId                 type : AreaID
object  : ospfRouterId                     type : RouterID
ospfVirtIfTxRetransmit
OSPF Traps
216ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

PoE Traps
pethMainPowerUsageOffNotification on page 218
pethMainPowerUsageOnNotification on page 219
pethPsePortOnOffNotification on page 220
The following topics are a catalog of the Power over Ethernet (PoE) trap messages in ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1217

pethMainPowerUsageOffNotification
## Description
This Notification indicates PSE Threshold usage indication off, the usage power is below the threshold.
At least 500 msec must elapse between notifications being emitted by the same object instance.
Object ID
## 1.3.6.1.2.1.105.0.3
Trap    : pethMainPowerUsageOffNotification
Objects : {  pethMainPseConsumptionPower }
## OID     : "1.3.6.1.2.1.105.0.3"
object  : pethMainPseConsumptionPower      type : Gauge32
pethMainPowerUsageOffNotificationPoE Traps
218ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

pethMainPowerUsageOnNotification
## Description
This Notification indicate PSE Threshold usage indication is on, the usage power is above the threshold.
At least 500 msec must elapse between notifications being emitted by the same object instance.
Object ID
## 1.3.6.1.2.1.105.0.2
Trap    : pethMainPowerUsageOnNotification
Objects : {  pethMainPseConsumptionPower }
## OID     : "1.3.6.1.2.1.105.0.2"
object  : pethMainPseConsumptionPower      type : Gauge32
PoE TrapspethMainPowerUsageOnNotification
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1219

pethPsePortOnOffNotification
## Description
This Notification indicates if Pse Port is delivering or not power to the PD. This Notification SHOULD be
sent on every status change except in the searching mode. At least 500 msec must elapse between
notifications being emitted by the same object instance.
Object ID
## 1.3.6.1.2.1.105.0.1
Trap    : pethPsePortOnOffNotification
Objects : {  pethPsePortDetectionStatus }
## OID     : "1.3.6.1.2.1.105.0.1"
object  : pethPsePortDetectionStatus       type : INTEGER
pethPsePortOnOffNotificationPoE Traps
220ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

SNMPv3 Traps
fallingAlarm on page 222
risingAlarm on page 223
The following topics are a catalog of the SNMPv3 trap messages in ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1221

fallingAlarm
## Description
The SNMP trap that is generated when an alarm entry crosses its falling threshold and generates an
event that is configured for sending SNMP traps.
Object ID
## 1.3.6.1.2.1.16.0.2
Trap    : fallingAlarm
Objects : {  alarmIndex, alarmVariable, alarmSampleType, alarmValue,
alarmFallingThreshold }
## OID     : "1.3.6.1.2.1.16.0.2"
object  : alarmFallingThreshold            type : Integer32
object  : alarmValue                       type : Integer32
object  : alarmSampleType                  type : INTEGER
object  : alarmVariable                    type : ObjectID
object  : alarmIndex                       type : INTEGER
fallingAlarmSNMPv3 Traps
222ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

risingAlarm
## Description
The SNMP trap that is generated when an alarm entry crosses its rising threshold and generates an
event that is configured for sending SNMP traps.
Object ID
## 1.3.6.1.2.1.16.0.1
Trap    : risingAlarm
Objects : {  alarmIndex, alarmVariable, alarmSampleType, alarmValue,
alarmRisingThreshold }
## OID     : "1.3.6.1.2.1.16.0.1"
object  : alarmRisingThreshold             type : Integer32
object  : alarmValue                       type : Integer32
object  : alarmSampleType                  type : INTEGER
object  : alarmVariable                    type : ObjectID
object  : alarmIndex                       type : INTEGER
SNMPv3 TrapsrisingAlarm
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1223

STP Traps
newRoot on page 225
topologyChange on page 226
The following topics are a catalog of the Spanning Tree Protocol (STP) trap messages in ExtremeXOS
## 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
224ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

newRoot
## Description
The newRoot trap indicates that the sending agent has become the new root of the Spanning Tree; the
trap is sent by a bridge soon after its election as the new root, e.g., upon expiration of the Topology
Change Timer, immediately subsequent to its election. Implementation of this trap is optional.
Object ID
## 1.3.6.1.2.1.17.0.1
Trap    : newRoot
Objects : {  extremeStpDomainStpdInstance }
## OID     : "1.3.6.1.2.1.17.0.1"
object  : extremeStpDomainStpdInstance     type : Integer32
STP TrapsnewRoot
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1225

topologyChange
## Description
A topologyChange trap is sent by a bridge when any of its configured ports transitions from the
Learning state to the Forwarding state, or from the Forwarding state to the Blocking state. The trap is
not sent if a newRoot trap is sent for the same transition. Implementation of this trap is optional.
Object ID
## 1.3.6.1.2.1.17.0.2
Trap    : topologyChange
Objects : {  extremeStpDomainStpdInstance }
## OID     : "1.3.6.1.2.1.17.0.2"
object  : extremeStpDomainStpdInstance     type : Integer32
topologyChangeSTP Traps
226ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

VRRP Traps
vrrpTrapAuthFailure on page 228
vrrpTrapNewMaster on page 229
The following topics are a catalog of the Virtual Router Redundancy Protocol (VRRP) trap messages in
ExtremeXOS 32.1.
The trap messages are listed alphabetically by trap name within major ExtremeXOS components. In the
back of the PDF document, an index lists all trap messages by Object ID.
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1227

vrrpTrapAuthFailure
## Description
A vrrpAuthFailure trap signifies that a packet has been received from a router whose authentication key
or authentication type conflicts with this router's authentication key or authentication type.
Implementation of this trap is optional.
Object ID
## 1.3.6.1.2.1.68.0.2
Trap    : vrrpTrapAuthFailure
Objects : {  vrrpTrapPacketSrc, vrrpTrapAuthErrorType }
## OID     : "1.3.6.1.2.1.68.0.2"
object  : vrrpTrapAuthErrorType            type : INTEGER
object  : vrrpTrapPacketSrc                type : IpAddress
vrrpTrapAuthFailureVRRP Traps
228ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

vrrpTrapNewMaster
## Description
The newMaster trap indicates that the sending agent has transitioned to 'Master' state.
Object ID
## 1.3.6.1.2.1.68.0.1
Trap    : vrrpTrapNewMaster
Objects : {  vrrpOperMasterIpAddr }
## OID     : "1.3.6.1.2.1.68.0.1"
object  : vrrpOperMasterIpAddr             type : IpAddress
VRRP TrapsvrrpTrapNewMaster
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1229

## Index
## Numerics
## 1.0.8802.1.1.2.0.0.1 176
## 1.0.8802.1.1.2.1.5.4795.0.1 177
## 1.3.111.2.802.1.1.8.0.1 11
## 1.3.6.1.2.1.10.166.11.0.1 184
## 1.3.6.1.2.1.10.166.11.0.2 181
## 1.3.6.1.2.1.10.166.11.0.3 183
## 1.3.6.1.2.1.10.166.11.0.4 182
## 1.3.6.1.2.1.10.166.11.0.5 180
## 1.3.6.1.2.1.10.166.11.0.6 179
## 1.3.6.1.2.1.10.166.3.0.1 192
## 1.3.6.1.2.1.10.166.3.0.2 189
## 1.3.6.1.2.1.10.166.3.0.3 191
## 1.3.6.1.2.1.10.166.3.0.4 190
## 1.3.6.1.2.1.10.166.4.0.1 185
## 1.3.6.1.2.1.10.166.4.0.2 186
## 1.3.6.1.2.1.10.166.4.0.3 188
## 1.3.6.1.2.1.10.166.4.0.4 187
## 1.3.6.1.2.1.10.246.0.1 194
## 1.3.6.1.2.1.10.246.0.2 195
## 1.3.6.1.2.1.10.246.0.3 193
## 1.3.6.1.2.1.1000.1.0.1 32
## 1.3.6.1.2.1.1000.1.0.2 31
## 1.3.6.1.2.1.105.0.1 220
## 1.3.6.1.2.1.105.0.2 219
## 1.3.6.1.2.1.105.0.3 218
## 1.3.6.1.2.1.14.16.2.10 211
## 1.3.6.1.2.1.14.16.2.11 216
## 1.3.6.1.2.1.14.16.2.12 210
## 1.3.6.1.2.1.14.16.2.13 208
## 1.3.6.1.2.1.14.16.2.14 207
## 1.3.6.1.2.1.14.16.2.15 206
## 1.3.6.1.2.1.14.16.2.16 205
## 1.3.6.1.2.1.14.16.2.2 209
## 1.3.6.1.2.1.14.16.2.3 214
## 1.3.6.1.2.1.14.16.2.4 203
## 1.3.6.1.2.1.14.16.2.5 213
## 1.3.6.1.2.1.14.16.2.6 202
## 1.3.6.1.2.1.14.16.2.7 212
## 1.3.6.1.2.1.14.16.2.8 204
## 1.3.6.1.2.1.14.16.2.9 215
## 1.3.6.1.2.1.16.0.1 223
## 1.3.6.1.2.1.16.0.2 222
## 1.3.6.1.2.1.17.0.1 225
## 1.3.6.1.2.1.17.0.2 226
## 1.3.6.1.2.1.55.2.0.1 156
## 1.3.6.1.2.1.68.0.1 229
## 1.3.6.1.2.1.68.0.2 228
## 1.3.6.1.2.1.80.0.1 23
## 1.3.6.1.2.1.80.0.2 25
## 1.3.6.1.2.1.80.0.3 24
## 1.3.6.1.2.1.81.0.1 26
## 1.3.6.1.2.1.81.0.2 28
## 1.3.6.1.2.1.81.0.3 27
## 1.3.6.1.3.37.2.0.1 164
## 1.3.6.1.3.37.2.0.10 161
## 1.3.6.1.3.37.2.0.11 174
## 1.3.6.1.3.37.2.0.12 159
## 1.3.6.1.3.37.2.0.13 172
## 1.3.6.1.3.37.2.0.14 166
## 1.3.6.1.3.37.2.0.15 169
## 1.3.6.1.3.37.2.0.16 171
## 1.3.6.1.3.37.2.0.17 158
## 1.3.6.1.3.37.2.0.2 167
## 1.3.6.1.3.37.2.0.3 163
## 1.3.6.1.3.37.2.0.4 160
## 1.3.6.1.3.37.2.0.5 165
## 1.3.6.1.3.37.2.0.6 168
## 1.3.6.1.3.37.2.0.7 170
## 1.3.6.1.3.37.2.0.8 173
## 1.3.6.1.3.37.2.0.9 162
## 1.3.6.1.3.61.1.0.1 22
## 1.3.6.1.3.92.1.1.0.1 198
## 1.3.6.1.3.92.1.1.0.2 197
## 1.3.6.1.4.1.15007.1.3.0.1 16
## 1.3.6.1.4.1.15007.1.3.0.2 18
## 1.3.6.1.4.1.15007.1.3.0.3 17
## 1.3.6.1.4.1.15007.1.3.0.4 19, 20
## 1.3.6.1.4.1.1916.0.10 125
## 1.3.6.1.4.1.1916.0.11 126
## 1.3.6.1.4.1.1916.0.15 108
## 1.3.6.1.4.1.1916.0.20 78
## 1.3.6.1.4.1.1916.0.21 79
## 1.3.6.1.4.1.1916.0.6 122
## 1.3.6.1.4.1.1916.0.7 82
## 1.3.6.1.4.1.1916.0.8 83
## 1.3.6.1.4.1.1916.0.9 88
## 1.3.6.1.4.1.1916.1.1.1.45.2.1 12
## 1.3.6.1.4.1.1916.1.1.1.45.2.2 13
## 1.3.6.1.4.1.1916.1.1.6.0.2 84
## 1.3.6.1.4.1.1916.1.1.6.0.3 127
## 1.3.6.1.4.1.1916.1.1.6.0.4 145
## 1.3.6.1.4.1.1916.1.12.7.0.1 81
## 1.3.6.1.4.1.1916.1.16.6.0.1 99
## 1.3.6.1.4.1.1916.1.16.6.0.2 100
## 1.3.6.1.4.1.1916.1.16.6.0.3 101
## 1.3.6.1.4.1.1916.1.17.4.0.1 142
## 230
ExtremeXOS® and Switch Engine™ SNMP Traps Reference for version 32.1

## 1.3.6.1.4.1.1916.1.17.4.0.2 142
## 1.3.6.1.4.1.1916.1.30.0.0.1 64
## 1.3.6.1.4.1.1916.1.32.3.0.1 143
## 1.3.6.1.4.1.1916.1.32.3.0.2 139
## 1.3.6.1.4.1.1916.1.32.3.0.3 146
## 1.3.6.1.4.1.1916.1.32.3.0.4 144
## 1.3.6.1.4.1.1916.1.33.4.0.1 141
## 1.3.6.1.4.1.1916.1.33.4.0.2 142
## 1.3.6.1.4.1.1916.1.33.4.0.3 140
## 1.3.6.1.4.1.1916.1.34.1.0.1 94
## 1.3.6.1.4.1.1916.1.34.2.0.1 90
## 1.3.6.1.4.1.1916.1.34.2.0.2 91
## 1.3.6.1.4.1.1916.1.34.2.0.3 92
## 1.3.6.1.4.1.1916.1.34.2.0.4 93
## 1.3.6.1.4.1.1916.1.34.2.0.5 89
## 1.3.6.1.4.1.1916.1.35.1.1 29
## 1.3.6.1.4.1.1916.1.36.1.0.1 87
## 1.3.6.1.4.1.1916.1.37.0.1 131
## 1.3.6.1.4.1.1916.1.37.0.2 128
## 1.3.6.1.4.1.1916.1.37.0.3 107
## 1.3.6.1.4.1.1916.1.37.0.4 106
## 1.3.6.1.4.1.1916.1.37.0.5 154
## 1.3.6.1.4.1.1916.1.37.0.6 129
## 1.3.6.1.4.1.1916.1.37.0.7 130
## 1.3.6.1.4.1.1916.1.39.5.0.1 153
## 1.3.6.1.4.1.1916.1.39.5.0.2 152
## 1.3.6.1.4.1.1916.1.39.5.0.3 149
## 1.3.6.1.4.1.1916.1.39.5.0.4 151
## 1.3.6.1.4.1.1916.1.39.5.0.5 148
## 1.3.6.1.4.1.1916.1.39.5.0.6 150
## 1.3.6.1.4.1.1916.1.4.13.2.0.2 124
## 1.3.6.1.4.1.1916.1.4.16 132
## 1.3.6.1.4.1.1916.1.40.3.0.1 58
## 1.3.6.1.4.1.1916.1.41.3.0.1 105
## 1.3.6.1.4.1.1916.1.41.3.0.2 104
## 1.3.6.1.4.1.1916.1.41.3.0.3 103
## 1.3.6.1.4.1.1916.1.41.3.0.4 102
## 1.3.6.1.4.1.1916.1.42.10.0.1 35
## 1.3.6.1.4.1.1916.1.42.10.0.2 34
## 1.3.6.1.4.1.1916.1.43.2.0.1 60
## 1.3.6.1.4.1.1916.1.43.2.0.2 59
## 1.3.6.1.4.1.1916.1.46.0.0.1 38
## 1.3.6.1.4.1.1916.1.46.0.0.2 37
## 1.3.6.1.4.1.1916.1.47.0.1 63
## 1.3.6.1.4.1.1916.1.50.0.1 119
## 1.3.6.1.4.1.1916.1.50.0.2 116
## 1.3.6.1.4.1.1916.1.50.0.3 121
## 1.3.6.1.4.1.1916.1.50.0.4 113
## 1.3.6.1.4.1.1916.1.50.0.5 118
## 1.3.6.1.4.1.1916.1.50.0.6 114
## 1.3.6.1.4.1.1916.1.50.0.7 117
## 1.3.6.1.4.1.1916.1.50.0.8 115
## 1.3.6.1.4.1.1916.1.50.0.9 120
## 1.3.6.1.4.1.1916.1.53.0.1 137
## 1.3.6.1.4.1.1916.1.53.0.2 138
## 1.3.6.1.4.1.1916.1.53.0.3 136
## 1.3.6.1.4.1.1916.1.53.0.4 134
## 1.3.6.1.4.1.1916.1.53.0.5 135
## 1.3.6.1.4.1.1916.1.53.0.6 133
## 1.3.6.1.4.1.1916.4.1.0.1 86
## 1.3.6.1.4.1.1916.4.1.0.2 66
## 1.3.6.1.4.1.1916.4.1.0.3 65
## 1.3.6.1.4.1.1916.4.1.0.5 109
## 1.3.6.1.4.1.1916.4.1.0.8 123
## 1.3.6.1.4.1.1916.4.13.0.1 95
## 1.3.6.1.4.1.1916.4.13.0.2 96
## 1.3.6.1.4.1.1916.4.15.0.1 21
## 1.3.6.1.4.1.1916.4.15.0.2 10
## 1.3.6.1.4.1.1916.4.3.0.1 98
## 1.3.6.1.4.1.1916.4.3.0.2 147
## 1.3.6.1.4.1.1916.4.3.0.3 97
## 1.3.6.1.4.1.1916.4.3.0.4 111
## 1.3.6.1.4.1.1916.4.3.0.5 112
## 1.3.6.1.4.1.1916.4.3.0.6 110
## 1.3.6.1.4.1.1916.4.3.0.7 85
## 1.3.6.1.4.1.1916.4.6.0.1 80
## 1.3.6.1.4.1.1916.4.7.0.1 77
## 1.3.6.1.4.1.1916.4.7.0.2 69
## 1.3.6.1.4.1.1916.4.7.0.3 68
## 1.3.6.1.4.1.1916.4.7.0.4 71
## 1.3.6.1.4.1.1916.4.7.0.5 72
## 1.3.6.1.4.1.1916.4.7.0.6 67
## 1.3.6.1.4.1.1916.4.7.0.7 70
## 1.3.6.1.4.1.1916.4.8.0.1 62
## 1.3.6.1.4.1.1916.4.8.0.2 61
## 1.3.6.1.4.1.1916.4.9.0.1 75
## 1.3.6.1.4.1.1916.4.9.0.2 74
## 1.3.6.1.4.1.1916.4.9.0.3 76
## 1.3.6.1.4.1.1916.4.9.0.4 73
## 1.3.6.1.4.1.5624.1.2.21.1.0.1 49
## 1.3.6.1.4.1.5624.1.2.21.1.0.2 48
## 1.3.6.1.4.1.5624.1.2.46.1.0.1 53
## 1.3.6.1.4.1.5624.1.2.46.1.0.2 50
## 1.3.6.1.4.1.5624.1.2.46.1.0.3 54
## 1.3.6.1.4.1.5624.1.2.46.1.0.4 51
## 1.3.6.1.4.1.5624.1.2.46.1.0.5 52
## 1.3.6.1.4.1.5624.1.2.52.1.0.1 47
## 1.3.6.1.4.1.5624.1.2.55.1.0.1 41
## 1.3.6.1.4.1.5624.1.2.55.1.0.2 42
## 1.3.6.1.4.1.5624.1.2.55.1.0.3 40
## 1.3.6.1.4.1.5624.1.2.55.1.0.4 43
## 1.3.6.1.4.1.5624.1.2.55.1.0.5 44
## 1.3.6.1.4.1.5624.1.2.6.0.1 200
## 1.3.6.1.4.1.5624.1.2.85.1.0.1 46
## 1.3.6.1.4.1.5624.1.2.85.1.0.2 45
## 1.3.6.1.6.3.1.1.5.3 14
## 1.3.6.1.6.3.1.1.5.4 15
## A
announcements 6
## C
conventions
notice icons 4
text 4
## Index

## D
documentation
feedback 6
location 5
## F
feedback 6
## N
notices 4
## P
product announcements 6
## S
support, see technical support
## T
technical support
contacting 6
## W
warnings 4
## Index