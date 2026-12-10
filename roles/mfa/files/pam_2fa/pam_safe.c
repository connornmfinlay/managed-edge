#ifdef HAVE_CONFIG_H
    #include "config.h"
#endif

#include "pam_safe.h"

static const char *DEFAULT_PROMPT = "TOTP code";
static const char *TEXT_PLAIN = "text/plain";

/**
 * Process all the data given by curl by simply ignoring it
 */
size_t curl_safe_callback_ignore (__attribute__((unused)) char *ptr,
                             size_t size, size_t nmemb,
                             __attribute__((unused)) void *userdata)
{
    return size * nmemb;
}
/**
 * Proess data given by curl by appending to a curl_response buffer
 */
size_t curl_safe_callback_copy (char *ptr, size_t size, size_t nmemb, void *userdata)
{
    struct curl_response *response = (struct curl_response *) userdata;
    size_t handled = size * nmemb;
    size_t remaining = HTTP_BUF_LEN - response->size - 1;

    if (size * nmemb > remaining) {
        return size * nmemb; // just consume
    }

    memcpy(response->buffer + response->size, ptr, handled);
    response->size += handled;
    response->buffer[response->size] = '\0';

    return handled;
}
PAM_EXTERN int pam_sm_setcred(__attribute__((unused)) pam_handle_t * pamh,
                              __attribute__((unused)) int flags,
                              __attribute__((unused)) int argc,
                              __attribute__((unused)) const char **argv)
{
    return PAM_SUCCESS;
}

int safe_validate_username(const char *username){
	char *cp;
	for(cp=username; *cp != '\0' ; cp++){
		char c = *cp;
		if(!(isalnum(c)|| c=='-' || c=='_')){
			return 0;
		}
	}
	return 1;
}

/** If the last response was text/plain content type return it as message to the user
 *
 */
void doMessage(CURL *curl,pam_handle_t *pamh, struct curl_response *res){
	char * type=NULL;
	pam_syslog(pamh,LOG_INFO,"response length %d",res->size);
	if( res->size > 0  ){
		pam_syslog(pamh,LOG_INFO,"message %s",res->buffer);
	}
	if( (curl_easy_getinfo(curl,CURLINFO_CONTENT_TYPE,&type) == CURLE_OK) && type){
		pam_syslog(pamh,LOG_INFO,"Content type %s",type);
		if (strncmp(type, TEXT_PLAIN, strlen(TEXT_PLAIN)) == 0 && res->size > 0) {
			pam_info(pamh,res->buffer);
		}
	}
	res->size=0; // clear buffer
}

// CALLED BY PAM_AUTHENTICATE
PAM_EXTERN int pam_sm_authenticate(pam_handle_t * pamh,
                                   int flags,
                                   int argc, const char **argv)
{
    const char* username=NULL;
    const char* rhost=NULL;
    char *url=NULL;
    char * url_loc=NULL;
    char * full_url=NULL;
    const char *authtok=NULL;
    int final_return = PAM_AUTH_ERR; // this is the default code unless check succeeds but leave as success while debugging
    int ret;
    CURL *curl = NULL;
    CURLcode res;
    char message[MAX_RHOST+128];
    char url_tmp[MAX_URL];
    int max_prompt=10;
    int user_ok=1; // is this a valid user
    int print_message=1;
	const char *prompt = DEFAULT_PROMPT;
    const char *url_arg="url=";
    const char *url_loc_arg="url_loc=";
    const char *max_prompt_arg="max_prompt=";
    const char *prompt_arg="prompt=";
    const char *no_message_arg="nomessage";
    int i;
    FILE *U;
    struct curl_response response_buffer;

    response_buffer.size=0;
    memset(response_buffer.buffer,0,HTTP_BUF_LEN);

    memset(message,0,MAX_RHOST+128);

    for(i=0;i<argc;++i){
    	size_t len = strlen(url_arg);
    	if( strncmp(url_arg,argv[i],len) == 0 ){
    		url = argv[i]+len;
    	}else if( strncmp(max_prompt_arg,argv[i],strlen(max_prompt_arg)) == 0){
    		max_prompt = atoi(argv[i]+strlen(max_prompt_arg));
    	}else if( strncmp(prompt_arg,argv[i],strlen(prompt_arg)) == 0 ){
    	    prompt = argv[i]+strlen(prompt_arg);
    	}else if( strncmp(url_loc_arg,argv[i],strlen(url_loc_arg)) == 0 ){
    	    	    url_loc = argv[i]+strlen(url_loc_arg);
    	}else if( strncmp(no_message_arg,argv[i],strlen(no_message_arg)) == 0 ){
    	    	    print_message=0;
    	}else{
    		pam_syslog(pamh,LOG_ERR,"Invalid argument %s",argv[i]);
    	}
    }

    if( max_prompt <= 0 ){
    	pam_syslog(pamh,LOG_ERR,"Bad max_prompt %d",max_prompt);
    	max_prompt=10;
    }
    if( prompt == NULL || strnlen(prompt,MAX_STRING) == 0){
    	pam_syslog(pamh,LOG_ERR,"Bad prompt");
    	prompt=DEFAULT_PROMPT;
    }
    if( url_loc != NULL){
    	U = fopen(url_loc,"r");
    	if( U == NULL){
    		pam_syslog(pamh,LOG_ERR,"Cannot open url_loc=%s",url_loc);
    	}else{
    		memset(url_tmp,0,MAX_URL);
    		url = fgets(url_tmp,MAX_URL,U);
    		for(i=0; url[i] != 0 && i < MAX_URL ; i++){
    			if( isspace(url[i])){
    				url[i] = 0;
    			}
    		}
    		fclose(U);
    	}
    }
    if( url == NULL || strnlen(url,MAX_STRING) == 0){
    	pam_syslog(pamh,LOG_ERR,"Empty url");
    	goto clean_cfg;
    }else{
    	pam_syslog(pamh,LOG_INFO,"url=[%s]\n",url);
    }

    // Get User
    if (pam_get_item(pamh, PAM_USER, (const void **)&username) != PAM_SUCCESS
    		|| !username
			|| !*username) {
    	pam_syslog(pamh,LOG_ERR,"Cannot determine username");
    	goto clean_cfg;
    }
    // Get rhost, continue if this fails as we can still verify a code
    ret = pam_get_item(pamh, PAM_RHOST, (const void **)&rhost);
    if ( ret != PAM_SUCCESS ) {
    	pam_syslog(pamh,LOG_INFO,"get rhost Failed %d\n",ret);
       	rhost=NULL;
    }
    if( !rhost || !*rhost){
    	rhost = NULL;
    }

    if( username ){
    	pam_syslog(pamh,LOG_INFO,"username=%s\n",username);
    }else{
    	goto clean_cfg;
    }
    if( ! safe_validate_username(username)){
    	goto clean_cfg;
    }
    if(rhost){
    	pam_syslog(pamh,LOG_INFO,"rhost=%s\n",rhost);
    }
    if(rhost && strnlen(rhost,MAX_STRING) >= MAX_RHOST){
       pam_syslog(pamh,LOG_INFO,"rhost too long");
       rhost=NULL;  // rhost will be too big for safe to process. This check also ensures message remains in bounds
    }
    curl = curl_easy_init();

    if( ! curl ){
    	pam_syslog(pamh,LOG_ERR,"Failed to init curl");
    	goto clean_cfg;
    }
    size_t url_len = strnlen(url,MAX_STRING)+strnlen(username,MAX_STRING)+8; // little be more padding than needed (2)
    full_url=calloc(url_len,1);
    if(! full_url){
    	// malloc failed
    	final_return = PAM_AUTHINFO_UNAVAIL;
    	goto clean_cfg;
    }
    snprintf(full_url,url_len,"%s/%s",url,username);
    if( curl_easy_setopt(curl, CURLOPT_URL, full_url) != CURLE_OK ) goto clean_cfg;
    //
    if( print_message == 1){
    	// store response body it may be a user message
    	if( curl_easy_setopt(curl,CURLOPT_WRITEFUNCTION,curl_safe_callback_copy) != CURLE_OK) goto clean_cfg;
    	if( curl_easy_setopt(curl,CURLOPT_WRITEDATA,(void *) &response_buffer) != CURLE_OK) goto clean_cfg;
    }else{
    	// messages disabled so discard response body
    	if( curl_easy_setopt(curl,CURLOPT_WRITEFUNCTION,curl_safe_callback_ignore) != CURLE_OK) goto clean_cfg;
    }
    if(rhost){
    	char *encoded=curl_easy_escape(curl,rhost,strnlen(rhost,MAX_RHOST));
    	if( ! encoded){
    		final_return = PAM_AUTHINFO_UNAVAIL;
    		goto clean_cfg;
    	}
        snprintf(message,sizeof(message),"rhost=%s",encoded);
        curl_free(encoded);
        // setup for possible message
    	// Do a poll for the grace_period case
    	if( curl_easy_setopt(curl,CURLOPT_POSTFIELDS,message) != CURLE_OK) goto clean_cfg;
    	res = curl_easy_perform(curl);
    	if( res == CURLE_OK){
    		doMessage(curl,pamh,&response_buffer);
    		long http_code=500;
    		curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&http_code);
    		 pam_syslog(pamh,LOG_INFO,"pre-check returned=%ld\n",http_code);
    		if( http_code == 200){
    			// successful pre-check
    			final_return = PAM_SUCCESS;
    			goto clean_cfg;
    		}else if( http_code == 204 || http_code == 409){
    			// No token for this user
    			final_return = PAM_CRED_UNAVAIL;
    			goto clean_cfg;
    		}else if( http_code == 410){
    			// max fails
    			final_return = PAM_MAXTRIES;
    			goto clean_cfg;
    		}else if( http_code == 403 ){
    			// No code allowed
    			user_ok = 0;
    		}else if ( http_code == 404){
    			// endpoint missing
    			pam_error(pamh,"MFA endpoint not available");
    			final_return = PAM_AUTHINFO_UNAVAIL;
    			goto clean_cfg;
    		}
    	}else{
    		pam_syslog(pamh,LOG_ERR,"pre-check failed=%d\n",res);
    		pam_error(pamh,"Error connecting to MFA endpoint");
    		final_return = PAM_AUTHINFO_UNAVAIL;
    		goto clean_cfg;
    	}
    }
    // need to check code

    // re-use to curl object to prevent re-connect.
    // only the post fields need updating.


    // if we have a rhosts field message will already contain this
    // so add code to existing message
    int start=0;
    if( rhost != NULL){
    	// we have an existing message so append new option
    	start = (int) strnlen(message,sizeof(message));
    	message[start]='&'; // append seperator and null terminate
    	start++;
    	message[start]=0;
    }


    while( max_prompt-- > 0){
    	// get the token
    	int token=-1;
    	char *response=NULL;
    	if (pam_prompt(pamh, PAM_PROMPT_ECHO_ON, &response, "%s: ",prompt) != PAM_SUCCESS) {
    		pam_syslog(pamh,LOG_ERR,"Unable to get 2nd factors");
    		goto clean_cfg;
    	}
    	if( response){
    		token = atoi(response);
    		free(response);
    	}
    	if( user_ok && token >= 0 && token < 1000000){

    		snprintf(message+start,sizeof(message)-1-start,"code=%d",token);
    		pam_syslog(pamh,LOG_DEBUG,"message=%s\n",message);
    		curl_easy_setopt(curl,CURLOPT_POSTFIELDS,message);
    		res = curl_easy_perform(curl);
    		if( res == CURLE_OK){
    			long http_code=500;
    			doMessage(curl,pamh,&response_buffer);
    			curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&http_code);
    			pam_syslog(pamh,LOG_INFO,"verify returned=%ld\n",http_code);
    			if( http_code == 200){
    				// sucessful validate
    				final_return = PAM_SUCCESS;
    				goto clean_cfg;
    			}else if( http_code == 404){
    				pam_error(pamh,"MFA endpoint not available");
    				final_return = PAM_AUTHINFO_UNAVAIL;
    				goto clean_cfg;
    			}else if( http_code == 403 ){
    		    	// No code allowed
    				user_ok = 0;
    			}
    		}else{
    			pam_syslog(pamh,LOG_ERR,"verify failed=%d\n",res);
    			pam_error(pamh,"Error connecting to MFA endpoint");
    			final_return = PAM_AUTHINFO_UNAVAIL;
    			goto clean_cfg;
    		}
    	}
    }
    final_return = PAM_MAXTRIES; // Too many tries
clean_cfg:
    pam_syslog(pamh,LOG_INFO,"return=%d\n",final_return);
	if( curl ){
		curl_easy_cleanup(curl);
	}
	if( full_url ){
		free(full_url);
	}
    return final_return;
}


