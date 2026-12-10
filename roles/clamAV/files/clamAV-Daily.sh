#!/bin/bash
CLAMAV_SCAN_CONF=/etc/clamav-scan.conf
QUARANTINE_DIR=/quarantine
tempscanfile=/tmp/filestoscan-`date +%F`
if [ -f "$tempscanfile" ]; then
    echo "$tempscanfile exists..... removing"
    rm $tempscanfile
fi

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
  cat $CLAMAV_SCAN_CONF | grep "^$ftype " | while read line;
  do
    fldr=`echo $line | awk '{ print $2 }'`

    find $fldr -type f -newermt "-24 hours" >> $tempscanfile
  done

clamdscan -f $tempscanfile --move $QUARANTINE_DIR/${ftype}/

done

#clamdscan -f $tempscanfile

rm $tempscanfile
