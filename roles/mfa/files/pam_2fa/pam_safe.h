#ifndef HEADER_PAM_SAFE_H
#define HEADER_PAM_SAFE_H

#ifdef HAVE_CONFIG_H
    #include "config.h"
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <syslog.h>
#include <ctype.h>
#include <curl/curl.h>
// These #defines must be present according to PAM documentation
#define PAM_SM_AUTH

#include <security/pam_appl.h>	//to be correctly init, define it before including pam_modules.h
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <security/pam_modutil.h>

#define AUTHTOK_INCORRECT "\b\n\r\177INCORRECT"
#define MAX_RHOST 128
// maximum value of string we accept in strnlen
//must be bigger than MAX_RHOST to avoid truncated value being used
#define MAX_STRING 512
// maximum value of url read from a file
#define MAX_URL 512

#define HTTP_BUF_LEN 256
struct curl_response {
    char buffer[HTTP_BUF_LEN];
    size_t size;
};
#endif /* HEADER_PAM_SAFE_H */
