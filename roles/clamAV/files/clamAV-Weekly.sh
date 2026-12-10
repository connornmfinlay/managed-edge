#!/bin/bash
CLAMAV_SCAN_CONF=/etc/clamav-scan.conf
QUARANTINE_DIR=/quarantine
 
if [ ! -d $QUARANTINE_DIR ]
then
  mkdir $QUARANTINE_DIR
  chown root:root $QUARANTINE_DIR
  chmod 700 $QUARANTINE_DIR
fi
 
cat $CLAMAV_SCAN_CONF | awk '{ print $1 }' | uniq | while read ftype
do
  if [ ! -d $QUARANTINE_DIR/${ftype} ]
  then
    mkdir $QUARANTINE_DIR/${ftype}
    chown root:root $QUARANTINE_DIR/${ftype}
    chmod 700 $QUARANTINE_DIR/${ftype}
  fi
 
  folder_list=`cat $CLAMAV_SCAN_CONF | grep "^${ftype} " | awk '{ print $2 }' | tr '\n' ' '`
  clamdscan --move $QUARANTINE_DIR/${ftype} $folder_list
 
done
