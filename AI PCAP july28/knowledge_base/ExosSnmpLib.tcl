#proc to get day,hour,min,sec value from timeticks oid value

proc snmp_timeticks {arg1} {

   set snmpget_day 0
   set snmpget_hour 0
   set snmpget_min 0
   set value1 [split $arg1 " "]

   if {[lindex $value1 5] == "day,"} {
      set snmpget_day [lindex $value1 4]
      set snmpget [split [lindex $value1 6] ":"]
      set snmpget_hour [lindex $snmpget 0]
      set snmpget_min [lindex $snmpget 1]
   } else {
      set snmpget [split [lindex $value1 4] ":"]
      set snmpget_hour [lindex $snmpget 0]
      set snmpget_min [lindex $snmpget 1]
   }

   return "$snmpget_day $snmpget_hour $snmpget_min"
}

#Proc to process Cli systemUptime
proc cli_sysuptime {arg1} {
   set cli_day 0
   set cli_hour 0
   set cli_min 0

   set value2 [lindex [split $arg1 "\n"] 17]
   set value2_length [llength $value2]

   for {set i 3} {$i < $value2_length} {incr i 2} {

      set split_value1 [lindex $value2 $i]
      set split_value2 [lindex $value2 [expr $i - 1]]

      if {$split_value1 == "day" || $split_value1 == "days" } {
         set cli_day $split_value2
      }
      if {$split_value1 == "hour" || $split_value1 == "hours"} {
         if {[string length $split_value2] == "1"} {
            set cli_hour "0$split_value2"
         } else {
            set cli_hour "$split_value2"
         }
      }
      if {$split_value1 == "minutes" || $split_value1 == "minute" } {
         if {[string length $split_value2] == "1"} {
            set cli_min "0$split_value2"
         } else {
            set cli_min "$split_value2"
         }
      }
   }

   return "$cli_day $cli_hour $cli_min"
}


#proc to process snmpget for authNoPriv security level

proc snmpget_authNoPriv {{dut 1} snmpuser_name snmpauth_name snmpget_oid snmpget_oid_check} {
   global DUT${dut}_IP

   foreach var1 $snmpuser_name var2 $snmpauth_name var3 $snmpget_oid var4 $snmpget_oid_check {
      result_debug "snmpget using $var2 for user \"$var1\""
      result_debug "---------------------------------------"
      set value [linuxSendACmd "snmpget -v3 -u $var1 -l authNoPriv -a $var2 -A password [set DUT${dut}_IP] $var3"]

      if {[regexp -nocase "$var4" $value]} {
         result_ok "snmpget is successfully completed"
      } else {
         result_error "snmpget is not successfully completed"
      }
   }
   return
}


#proc to process snmpget for authNoPriv security level with VR

proc snmpget_authNoPriv_VR {{dut 1} snmpuser_name snmpauth_name snmpget_oid snmpget_oid_check vrname} {
   global DUT${dut}_IP

   foreach var1 $snmpuser_name var2 $snmpauth_name var3 $snmpget_oid var4 $snmpget_oid_check {
      result_debug "snmpget using $var2 for user \"$var1\""
      result_debug "---------------------------------------"
      set value [linuxSendACmd "snmpget -v3 -u $var1 -l authNoPriv -a $var2 -A password [set DUT${dut}_IP] $var3 -n $vrname -t 5"]

      if {[regexp -nocase "$var4" $value]} {
         result_ok "snmpget is successfully completed"
      } else {
         result_error "snmpget is not successfully completed"
      }
   }
   return
}


#proc to process snmpget for NoauthNoPriv security level

proc snmpget_noAuthNoPriv {{dut 1} snmpuser_name snmpget_oid snmpget_oid_check} {
   global DUT${dut}_IP

   foreach var1 $snmpuser_name var2 $snmpget_oid var3 $snmpget_oid_check {
      result_debug "snmpget using noauth anopriv for user \"$var1\" "
      result_debug "--------------------------------------------------"
      set value [linuxSendACmd "snmpget -v3 -u $var1 -l noAuthNoPriv [set DUT${dut}_IP] $var2"]

      if {[regexp -nocase "$var3" $value]} {
         result_ok "snmpget is successfully completed"
      } else {
         result_error "snmpget is not successfully completed"
      }
   }
   return
}

#proc to process snmpget for NoauthNoPriv security level with VR

proc snmpget_noAuthNoPriv_VR {{dut 1} snmpuser_name snmpget_oid snmpget_oid_check vrname} {
   global DUT${dut}_IP

   foreach var1 $snmpuser_name var2 $snmpget_oid var3 $snmpget_oid_check {
      result_debug "snmpget using noauth anopriv for user \"$var1\" "
      result_debug "--------------------------------------------------"
      set value [linuxSendACmd "snmpget -v3 -u $var1 -l noAuthNoPriv [set DUT${dut}_IP] $var2 -n $vrname -t 5"]

      if {[regexp -nocase "$var3" $value]} {
         result_ok "snmpget is successfully completed"
      } else {
         result_error "snmpget is not successfully completed"
      }
   }
   return
}

#proc to process snmpget for authPriv security level

proc snmpget_authPriv {{dut 1} snmpuser_name snmpauth_name snmppriv_name snmpget_oid snmpget_oid_check} {
   global DUT${dut}_IP

   foreach var1 $snmpuser_name var2 $snmpauth_name var3 $snmppriv_name  var4 $snmpget_oid var5 $snmpget_oid_check {
      result_debug "snmpget using $snmpauth_name for user \"$var1\""
      result_debug "-----------------------------------------------"
      set value [linuxSendACmd "snmpget -v3 -u $var1 -l authPriv -a $var2 -A password -x $var3 -X password [set DUT${dut}_IP] $var4"]

      if {[regexp -nocase "$var5" $value]} {
         result_ok "snmpget is successfully completed"
      } else {
         result_error "snmpget is not successfully completed"
      }
   }
   return
}

#proc to process snmpget for authPriv security level with VR

proc snmpget_authPriv_VR {{dut 1} snmpuser_name snmpauth_name snmppriv_name snmpget_oid snmpget_oid_check vrname} {
   global DUT${dut}_IP

   foreach var1 $snmpuser_name var2 $snmpauth_name var3 $snmppriv_name  var4 $snmpget_oid var5 $snmpget_oid_check {
      result_debug "snmpget using $snmpauth_name for user \"$var1\""
      result_debug "-----------------------------------------------"
      set value [linuxSendACmd "snmpget -v3 -u $var1 -l authPriv -a $var2 -A password -x $var3 -X password [set DUT${dut}_IP] $var4 -n vrname -t 5"]

      if {[regexp -nocase "$var5" $value]} {
         result_ok "snmpget is successfully completed"
      } else {
         result_error "snmpget is not successfully completed"
      }
   }
   return
}

#procedure to convert a ip address to hex value to be used for snmp commands
proc convertIpToHex_v2 {args} {
     parse_args convertIpToHex_v2 $args {
	 ipAddress ""
	 }
	   
    set hexValue ""   
	foreach char [split $ipAddress "."] {
		append hexValue [format %.2X $char]
	 }
	set hexValue "0x${hexValue}"
	return $hexValue
}

################################################################
#  [SnmpCheckKeyValue_snmp]
#
#  Execute a CLI command/take log from the file, checks the key/value pair (combination described below)
#  for existance in the output. This proc takes 2 required args "command" and "parameterList"
#  and other optional args as described below.
#
#  Input Variables:
#      - <command> - Snmp command to execute
#      - <parameterList> - a list of keys to look for values
#                          Note: only support one key right now (Combination described in usage)
#      - [testNo] - test number to be printed for reference in report.txt
#      - [comment] - text for comment for reference purposes to be put in report.txt
#      - [time] - time sensitive checkKeyValue
#                sTime seconds denotes wait time initially before starting the checks
#                iTime seconds denotes interval time to wait in between checks
#                dTime seconds denotes expected time that should be passed
#                fTime seconds denotes the max time limit before the check fails
#      - [reportResults] - report error if failure, otherwise just return ok or error.
#  Output Variables:
#      - [time]
#                rTime seconds denotes the time taken by the check for pass/fail.
#
#  Return Value:
#      - returns "ok" if success "error" if failure
#
#Usage:
#   lappend parameterList "Key1 value" ;value right after key
#   lappend parameterList "Key2" ;key exists
#   lappend parameterList "Key2 notExist"
#   lappend parameterList "Key3 value inLine" ;value somewhere in the line
#   lappend parameterList "Key3 value inLine exist 3" ;value somewhere in the 3th line after key, subject to limitations
#   lappend parameterList "Key3 value inLine notExist"
#   For key with spaces
#   lappend parameterList "{.1.3.6.1.2.1.1.1.0 = STRING:}"
#   SnmpCheckKeyValue_snmp  "snmpwalk -v2c -c public -On 10.127.11.30 1.3.6.1.2.1.1" $parameterList
#   lappend parameterList "{.1.3.6.1.2.1.1.1.0} {.1.3.6.1.2.1.1.5.0} inLine exist 4"
#   set result [SnmpCheckKeyValue_snmp "snmpwalk -v2c -c public -On 10.127.11.30 1.3.6.1.2.1.1" $parameterList -time {s: 200 i: 8 d: 252 f: 260 r}]
#
# Category: VerifySnmpOutput
################################################################

proc SnmpCheckKeyValue_snmp {command parameterList args} {

   global spawn_id FAILSUMMARY
   global tftpServerList
   global tftpServerLogin
   global tftpServerPasswd
   global tftpServerTftpboot
   set tftpServerTftpboot "/tftpboot"
   #set tftpServerList "10.120.89.91"
   #set tftpServerLogin "autotest-sc"
   #set tftpServerPasswd "glitterpen1"
   if {![info exists FAILSUMMARY]} {
       set FAILSUMMARY 0
   }
   set tmp "Tmp"
   set pwd [pwd]
   set pid _[pid]
   append pid "_"
   set random_number [random 10000]
   append pid $random_number
   set done 0

   if {[regexp -nocase "clitest" $pwd]} {
       global tmpPath
       set tmp $tmpPath
   }

   ::parse_args SnmpCheckKeyValue_new $args {
      testNo  "CheckKeyValue"
      comment ""
      time    0
      reportResults 1
      showError "true"
      reportFailAsSkip 0
   }

   if {$time != "0"} {
      set sTime [lindex $time 1] ; # time to initally wait before starting
      set iTime [lindex $time 3] ; # interval time to wait between checks
      set dTime [lindex $time 5] ; # expected time that we should pass
      set fTime [lindex $time 7] ; # max time we wait before failing the test
      set rTime [lindex $time 8]
      upvar $rTime retTime
      ::exSleep $sTime
   } else {
      set sTime 2; set iTime 1; set dTime 1; set fTime 1;
   }
   set ttime     $sTime

   login_linux $tftpServerList $tftpServerLogin $tftpServerPasswd

   set fd_in1 [open "Tmp/tmp$pid" "w"]
   puts $fd_in1 "$command"
   close $fd_in1
   lappend filestoupload "Tmp/tmp$pid"

   CheckTftpPutMulti $filestoupload -nameFormat static
   exSleep 2

   set fd_in [open "$tmp/tmp_$testNo$pid" "w"]
   puts $fd_in [linuxSendACmd "sh $tftpServerTftpboot/tmp$pid"]
   close $fd_in
   set fd_in [open "$tmp/tmp_$testNo$pid" "r"]

   if {([regexp -- {[\/]} $command]) && ([string match {for file operation:*} $comment]) } {
      # Command is passed as a file, read the file instead
      # of running the command
      if {$reportResults == 1 || $reportFailAsSkip} {
         ::report_start_test "Checking parameters $comment"
      }
      # No time feature supported for command passed as file.
      set sTime 2; set iTime 1; set dTime 1; set fTime 1;
   } else {
      if {$reportResults == 1 || $reportFailAsSkip} {
         ::report_start_test "Checking <[lindex $command 0]> parameters $comment"
      }
   }

   #set parameterList [::_EnhancePioneerParameterList $parameterList]
   #set parameterList [::_EnhanceStackingParameterList $parameterList]
   foreach itemList $parameterList {
      set key [lindex $itemList 0]
      set valueWanted [lindex $itemList 1]
      set dataArray($key,$valueWanted,found) "keyNotFound"  ;#might have the same key
      set dataArray($key,$valueWanted,flag) "exist"
      if {[lindex $itemList 3] == "notExist"} {set dataArray($key,$valueWanted,flag) "notExist"}
      if {[lindex $itemList 2] == "notExist"} {set dataArray($key,$valueWanted,flag) "notExist"}
      if {[lindex $itemList 1] == "notExist"} {set dataArray($key,$valueWanted,flag) "notExist"}
   }


while {!$done} {
   set previousLine ""
   while {[gets $fd_in line] != -1} {
      set nextLineStart [tell $fd_in]
#   result_debug "----- Line=|$line|"
      foreach itemList $parameterList {
         set key [lindex $itemList 0]
         set valueWanted [lindex $itemList 1]
         if {[regexp -nocase -indices -- $key $line matchedRange] == 1} {
            #found the key
            result_debug "Key: |$key| line: |$line| matchedRange: |$matchedRange|"
            set searchOption [lindex $itemList 2]
            if {$searchOption == "inLine" } {
               #this is a quick hack, so it might be confusing
               set lineOption [lindex $itemList 4]
               if {$lineOption == "" } { set lineOption 0 }
               if {$lineOption > 0 } {
                  #get the value on some line after the line where the key is found
                  #this won't work if using the same key
                  for { set i 0 } { $i < $lineOption } { incr i } {
                     gets $fd_in tmpLine
                  }
                  result_debug "Wanted line ${lineOption} after key: |$tmpLine|"
                  #got needed line, backtrack so next key search works
                  seek $fd_in $nextLineStart
               } elseif {$lineOption == -1 } {
                  result_debug "Wanted the line before key: |$line|"
                  set tmpLine $previousLine
               } else {
                  set tmpLine $line
               }
               #value can be anywhere in this line
               if {[regexp -nocase -- $valueWanted $tmpLine] == 1 } {
                   #value looking for found
                  if {$dataArray($key,$valueWanted,found) == $valueWanted } {
                     result_debug "Multiple Key: |$key| valueFound inLine: |$valueWanted|"
                  } else {
                     set dataArray($key,$valueWanted,found) $valueWanted
                     result_debug "Key: |$key| valueFound inLine: |$valueWanted|"
                  }
               } else {
                  if {$dataArray($key,$valueWanted,found) == "notExist" } {
                     set dataArray($key,$valueWanted,found) "keyFoundValueNotFound"
                     result_debug "Key: |$key| valueFound in Line: |$dataArray($key,$valueWanted,found)|"
                  }
               }
            } elseif {$valueWanted == "exist"} {
               regexp -nocase -- $key $line pattern
               result_debug "Key: |$key| found with matched pattern |$pattern|"
               if {$dataArray($key,$valueWanted,found) == "exist"} {
                  result_warning "Multiple key found!!"
               }
               set dataArray($key,$valueWanted,found) "exist"
            } elseif { $valueWanted == "notExist" } {
               regexp -nocase -- $key $line pattern
               result_debug "Key: |$key| found with matched pattern |$pattern|"
               set dataArray($key,$valueWanted,found) "exist"
            } else {
               #value is right after key
               set keyEnd [expr [lindex $matchedRange 1] + 1]
               set lineAfterKey [string range $line $keyEnd end]
               #result_debug "lineAfterKey: |$lineAfterKey|"
               set valueFound [lindex $lineAfterKey 0]
               if { ([string tolower $valueWanted] == [string tolower $valueFound]) } {
                  if {$dataArray($key,$valueWanted,found) == $valueFound } {
                     result_warning "Multiple key found!!"
                  }
                  set dataArray($key,$valueWanted,found) $valueFound
                  result_debug "Key: |$key| valueFound: |$valueFound|"
               }
            }
        }
     }
     set previousLine $line
   }
   close $fd_in
   file delete "$tmp/tmp_$testNo$pid"
   set returnCode "ok"
   foreach itemList $parameterList {
      set key [lindex $itemList 0]
      set valueWanted [lindex $itemList 1]
      set valueFound $dataArray($key,$valueWanted,found)
      set flag $dataArray($key,$valueWanted,flag)
      if {$flag == "exist"} {
         if { ([string tolower $valueWanted] == [string tolower $valueFound])||$valueWanted=="" } {
            if {$reportResults == 1} {
                result_ok "Chk key <$key> with val <$valueWanted> pass"
            } else {
                result_debug "Chk key <$key> with val <$valueWanted> pass"
            }
         } else {
            if {$ttime > $fTime} {
               if {$reportResults == 1} {
                   if {$reportFailAsSkip} {
                       result_skip "Chk key <$key> fail. Wanted <$valueWanted> BUTGOT <$valueFound>"
                       if {$FAILSUMMARY != 0} {
                           lappend FAILSUMMARY "Chk key <$key> fail. Wanted <$valueWanted> BUTGOT <$valueFound>"
                       }
                   } else {
                       result_error "Chk key <$key> fail. Wanted <$valueWanted> BUTGOT <$valueFound>"
                       if {$FAILSUMMARY != 0} {
                           lappend FAILSUMMARY "Chk key <$key> fail. Wanted <$valueWanted> BUTGOT <$valueFound>"
                       }
                   }
               } else {
                   result_debug "Chk key <$key> fail. Wanted <$valueWanted> BUTGOT <$valueFound>"
               }
               set returnCode "error"
            } else {
               set returnCode "error"
            }
         }
      } elseif {$flag == "notExist"} {
          if { $valueFound == "keyNotFound"  } {
             if {$reportResults == 1} {
                 result_ok "Chk key <$key> with val <$valueWanted>, flag <$flag> pass"
             } else {
                 result_debug "Chk key <$key> with val <$valueWanted>, flag <$flag> pass"
             }
         } else {
            if {$ttime > $fTime} {
               if {$reportResults == 1} {
                   if {$reportFailAsSkip} {
                       result_skip "Chk key <$key> with val <$valueWanted>, flag <$flag> fail. \
                                Wanted <$valueWanted> BUTGOT <$valueFound>"
                       if {$FAILSUMMARY != 0} {
                           lappend FAILSUMMARY "Chk key <$key> with val <$valueWanted>, flag <$flag> fail. \
                                Wanted <$valueWanted> BUTGOT <$valueFound>"
                       }
                   } else {
                       result_error "Chk key <$key> with val <$valueWanted>, flag <$flag> fail. \
                                Wanted <$valueWanted> BUTGOT <$valueFound>"
                       if {$FAILSUMMARY != 0} {
                           lappend FAILSUMMARY "Chk key <$key> with val <$valueWanted>, flag <$flag> fail. \
                                Wanted <$valueWanted> BUTGOT <$valueFound>"
                       }
                   }
               } else {
                  result_debug "Chk key <$key> with val <$valueWanted>, flag <$flag> fail. Wanted <$valueWanted> BUTGOT <$valueFound>"
               }
               set returnCode "error"
            } else {
               set returnCode "error"
            }
         }
      } else {
          result_error "Unexpected flag option"
          set returnCode "error"
      }
   }

   # we want to end the testing if
   # 1) no failures
   # 2) we were not timing this test
   # 3) we exceeded the max time allowed
   # otherwise, we want to increment the time
   if {($returnCode == "ok") || ($time == "0") || ($ttime > $fTime)} {
       set done 1
   } else {
      result_debug "sleeping for $iTime secs..."
      result_debug "CheckKeyValue sleep: time= $ttime out of $fTime seconds"
      ::exSleep $iTime
      set ttime [expr $ttime + $iTime]
   }
   foreach itemList $parameterList {
      set key [lindex $itemList 0]
      set valueWanted [lindex $itemList 1]
      set dataArray($key,$valueWanted,found) "keyNotFound"
  }
}
   set retTime [expr $ttime-$iTime]   ;# decr back last updated ttime for accuracy
   if {$reportResults == 1 || $reportFailAsSkip} {
      ::report_end_test
   }
   return $returnCode
}


proc UploadAndVerifyCapturedPacket_snmp {testNo parameterList} {
   global DUT1_CONNECT
   global tftpServerList
   global tftpServerLogin
   global tftpServerPasswd tftpServerTftpboot
   global DUTs_info
   set tftpServerTftpboot "/tftpboot"

     Login $DUT1_CONNECT
     lappend pList "{.*rw.*$testNo.txt} exist"
     unset pList

    set tftpServer  [lindex $tftpServerList 0]
   
     # updated script for 5320 Variants  
     	
    if {[regexp -nocase "5320|VPEX.*5320" $DUTs_info(DUT1,platform)]} {
      SendACmd "tftp put $tftpServer vr vr-mymgmt $testNo.txt"
      set result [SendACmd "tftp put $tftpServer vr vr-mymgmt $testNo.txt"]	
    } else {
      SendACmd "tftp put $tftpServer vr vr-Mgmt $testNo.txt"
      set result [SendACmd "tftp put $tftpServer vr vr-Mgmt $testNo.txt"]
    }
    
    puts "for debug result: $result"

    if {[regexp -nocase "done!" $result]} {
       result_ok "Trap capture uploading to TFTP server successfully completed"
    } else {
       result_error "Trap capture uploading to TFTP server not successfully completed"
       result_error "Reason : $result"
    }

    login_linux $tftpServerList $tftpServerLogin $tftpServerPasswd
    linuxSendACmd "cd $tftpServerTftpboot"
    set output [linuxSendACmd "cat $testNo.txt"]
	foreach var1 $parameterList {
    
    if { [regexp ".*$var1.*" $output ] } {
        result_ok "$var1 is present as expected"
    } else {
        result_error "$var1 is not present which is unexpected"
		
    }
    }
    linuxSendACmd "rm -rf $tftpServerTftpboot/$testNo.txt"
	Login $DUT1_CONNECT
	SendACmd "rm /usr/local/cfg/$testNo.txt"
    
}



proc Telnet_login_snmp {ipaddress} {
  send "telnet $ipaddress\r"
    expect "login:" {
        send "admin\r"
    }
    expect "password:" {
        send "\r"
    }

    expect "#" {
        send "\r"
        result_debug "\ntelnet successfully"
        send "logout\r"
    }

}


proc startPacketCapture_snmp { port dstIp dump {int "eth0:1"} } {

     result_debug "Starting packet_capture"
     send "!sh\r"
     send "cd /usr/local/cfg\r"
      send "tcpdump -vv -i $int '((dst host $dstIp) and (port $port))'  > $dump.txt\r"

     result_debug "tcpdump -vv -i $int '((dst host $dstIp) and (port $port))'  > $dump.txt"
	  #Adding this sleep to avoid timing issues so that we can ensure tcpdump-run starts capturing the packets
	  sleep 30
}


proc stopPacketCapture_snmp {testNo} {
      result_debug "stopping capture"
      send "!sh\r"
      send "cd /usr/local/cfg\r"
          send "cat $testNo\r"
                  sleep 30
                  send "\x03"
                  send "\r"
                  send  "exit\r"

}

proc PortNum_snmp {port} {
        if {![Platform_IsStack -dut 1] &&  ![string equal -nocase [GetPlatform "DUT1"] "vpex"]} {
                set slotnum 1
                set portnum $port
        } else {
                set p [regexp {([1-8]):([0-9]+)} $port matched slotnum portnum]
        }
        return [expr [expr 1000 * $slotnum] + $portnum]
}

proc PortNum_snmp_split {port} {
        result_debug "value of port is $port"
		global DUTs_info
		Login $DUTs_info(DUT1,connect)
                set platform [GetPlatform "DUT1"]		
		result_debug "Platform of DUT is $platform"
		set platform [GetPlatform "DUT1"] 
       	if {![Platform_IsStack -dut 1] &&  ![regexp -nocase "vpex" $platform]} {
                set slotnum 1
                set portnum $port
        } else {
        set portIfIndexList [split $port ":"] 
		set slotnum [lindex $portIfIndexList 0]
		set portnum [lindex $portIfIndexList 1]
		result_debug "value of slotnum is $slotnum"
		result_debug "value of portnum is $portnum"
	 
        }
        return [expr [expr 1000 * $slotnum] + $portnum]
}
proc convertIpToHexUnderscore {ipAddress} {
   	   
    set charUnderscore "_"
	set hexValue ""   
	foreach char [split $ipAddress "."] {
		append hexValue [format %.2X $char]
		set hexValue "${hexValue}${charUnderscore}"
	 }
	result_debug "hexValue before trim is $hexValue"
	set hexValue [ string trimright $hexValue $charUnderscore]
	result_debug "hexValue after trim is $hexValue"
	set hexValue [string tolower $hexValue]
	return $hexValue
}

################################################################
#  Procedure Name: snmpHandleTraps_NoErr
#
#  Description:
#     The Net-snmp's 'snmptrapd' utility receives the trap 
#     message from the SNMP agent and it logs the trap information 
#     in a temporary file (/tmp/snmp_trap_<dut ip address>). 
#     This procedure parses the temporary file for the given key 
#     value. 
#
#  Input Variables:
#
#     paramList - List of key to be checked with the received 
#                 trap log message
#     dut  - DUT from which the trap message is expected.
#
#  Optional Args:
#     time - Time sensitive check for the trap message generation.
#            Starting time, interval and end time can be specified.
#            The script initially waits for starting time and
#            waits for interval time, until the end time is reached
#            or the script passes.
#     fd - File descriptor of open log file
#
#  Output Variables:
#     None
#
#  Return Variables:
#    0 - On failure
#    1 - On success
#
#  Possible Usage:
#    <Generate trap message ...>
#    lappend paramList "{.*SNMPv2-MIB::snmpTrapOID.0.*linkup.*} exist"
#    lappend paramList "{.*SNMPv2-MIB::snmpTrapOID.0.*ifAdmin.*} notExist"
#    snmpHandleTraps $paramList -dut 20.0.0.3 -time {s: 10 i: 5 e: 30 }
###############################################################
proc ::snmpHandleTraps_NoErr { paramList args } {
   
   set func "snmpHandleTraps_NoErr:"
   set found 0

   ::parse_args snmpHandleTraps_NoErr $args {
       dut ""
       time 0
       fd "NULL"
       comment  "snmpHandleTraps"
   }

   if { $dut == "" || [llength $paramList] == 0 } {
       #::result_error "$func dut and paramList must be specified"
       return 0
   }

   ::report_start_test "$comment"
   ::snmpDebug DEBUG "$func dut-$dut time-$time fd-$fd" $fd

   ::result_debug "\n-- Handling SNMP traps on DUT $dut --"

set snmp_trap_newformat ""
## New code added to verify snmp trap file
  set snmp_trap_newformat /tmp/snmp_trap_newformat
  if { [catch { open $snmp_trap_newformat r } trap_fm] } {
     #::result_error "$func unable to open $snmp_trap_newformat : $trap_fm"
	 ::result_debug "$func unable to open $snmp_trap_newformat : $trap_fm"
     ::snmpDebug LOG "$func unable to open $snmp_trap_newformat : $trap_fm" $fd
     eval [file delete -force $snmp_trap_newformat]
     #::report_end_test
     return 0
  }
   set p_trapFile [read -nonewline $trap_fm]
   set trapFile snmp_trap_$p_trapFile
   set trapFile "$trapFile"
   set newformat_trapFile "$trapFile"
   set trapFileH /tmp/snmp_trap_$dut
   catch { exec cat  "/tmp/$trapFile" > $trapFileH } traplog
   ::result_debug "The trapFile log is $trapFileH"
   close $trap_fm
   eval [file delete /tmp/snmp_trap_newformat]
   set trapFile $trapFileH
   ::result_debug "\n <-------- trapFile Name : $trapFile ----->"
   ::snmpDebug DEBUG "$func Trap file is $trapFile" $fd
   eval [file delete /tmp/$newformat_trapFile]

   if { $time != 0 } {
      set sTime [lindex $time 1]
      set iTime [lindex $time 3]
      set eTime [lindex $time 5]
      ::snmpDebug LOG "Starting at $sTime, interval $iTime and finish at $eTime sec" $fd
      ::result_debug "waiting for $time seconds to receive trap"
      ::exSleep $sTime
      set elpTime $sTime
   }
  ::exSleep 10
  set trap_fd 0 
  while { 1 } {
     if  {[ file exists $trapFile ] } {
        ::snmpDebug DEBUG "$func - opening the trap file\n" $fd
        if { [catch { open $trapFile r } trap_fd] } {
           #::result_error "$func unable to open $trapFile : $trap_fd"
		   ::result_debug "$func unable to open $trapFile : $trap_fd"
           ::snmpDebug LOG "$func unable to open $trapFile : $trap_fd" $fd
           eval [file delete -force $trapFile]
           ::report_end_test
           return 0
        }
        
        # We have got the trap file. Its time to read its contents
        while { [gets $trap_fd line] >= 0 } {
           set errList ""
           set foundList ""
           ::snmpDebug DEBUG "$func Content of $trapFile : $line" $fd
           foreach param $paramList {
              set key [lindex $param 0]
              set status [lindex $param 1]
              if { [regexp -nocase $key $line] } {
                 ::snmpDebug DEBUG "$func $key  MATCHED" $fd
                 if {[string compare [string tolower $status] "notexist"] == 0 } {
                    lappend errList "{$key} $status"
                 } else {
                    lappend foundList "{$key} exist"
                 }
              } else {
                 ::snmpDebug DEBUG "$func $key NOT MATCHED" $fd
                 if {[string compare [string tolower $status] "notexist"] == 0 } {
                    lappend foundList "{$key notExist}"
                 } else {
                    lappend errList "{$key $status}"
                 }
              }
           }

           if {[llength $foundList] != 0 && [llength $errList] == 0} {
              break
           }
        }
 
        if { $time != 0 && [llength $errList] != 0 } {
           if {$elpTime < $eTime} {
              ::result_debug "Sleep for $iTime seconds, already waited \
                            $elpTime sec"
              ::exSleep $iTime
              set elpTime [expr $elpTime + $iTime]
              ::snmpDebug DEBUG "$func elapsdtime $elpTime, endTime $eTime, \
                               got trap, but not the needed one" $fd
           } elseif {$elpTime >= $eTime} {
              #::result_error "$func unable to get the trap even after \
                            $eTime sec. FAIL"
			  ::result_debug "$func unable to get the trap even after \
                            $eTime sec. FAIL"
              ::snmpDebug DEBUG "$func - End\n" $fd
             ::report_end_test
              close $trap_fd
              return 0
           }
        } else {
           # Check we have any not matching entry, print them
           if  {[llength $errList ] != 0} {
              foreach result $errList {
                # ::result_error "$result. FAIL"
				 ::result_debug "$result. FAIL"
                 ::snmpDebug LOG "$result. FAIL" $fd
              }
           }

           # Check we have any matching entry, print them
           if  {[llength $foundList ] != 0} {
              foreach result $foundList {
                 ::result_ok "$func $result. PASS"
                 ::snmpDebug LOG "$func result is $result" $fd
				 eval [file delete -force $trapFile]
              }
           }

           ::snmpDebug DEBUG "$func - End\n" $fd
           ::report_end_test
           close $trap_fd
           return 1
        }
        close $trap_fd
     } else {
        if { $time == 0 } {
           #::result_error "$func Trap file $trapFile does not exist. FAIL"
		   ::result_debug "$func Trap file $trapFile does not exist. FAIL"
           ::snmpDebug DEBUG "$func Trap file $trapFile not exist - End\n" $fd
           ::report_end_test
           return 0
        } elseif {$elpTime >= $eTime} {
           #::result_error "Waited for $elpTime sec, but didn't get the \
                         trap file. FAIL"
		   ::result_debug "Waited for $elpTime sec, but didn't get the \
                         trap file. FAIL"
           ::snmpDebug DEBUG "$func Trap file $trapFile not exist - End\n" $fd
           ::report_end_test
           return 0
        } else {
           ::result_debug "Sleep for $iTime seconds, already waited $elpTime sec"
           ::exSleep $iTime
           set elpTime [expr $elpTime + $iTime]
           ::snmpDebug DEBUG "$func elapsdtime $elpTime, endTime $eTime, \
                            not yet got the trap file" $fd
        }
     } 
  }
  ::snmpDebug DEBUG "$func - End\n" $fd
  ::report_end_test
  return 1
}
