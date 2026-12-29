/* Synthetic local peer only. Test capability from inherited stdin; no install. */
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <CommonCrypto/CommonHMAC.h>
static int read_all(int fd,unsigned char *p,size_t n) {
    size_t k=0;while(k<n){ssize_t r=read(fd,p+k,n-k);if(r<0&&errno==EINTR)continue;if(r<=0)return 0;k+=(size_t)r;}return 1;
}
static int write_all(int fd,const unsigned char *p,size_t n) {
    size_t k=0;while(k<n){ssize_t r=write(fd,p+k,n-k);if(r<0&&errno==EINTR)continue;if(r<=0)return 0;k+=(size_t)r;}return 1;
}
static void mac(const unsigned char key[32],const char *domain,const unsigned char *wire,size_t wire_n,const unsigned char *previous,size_t previous_n,unsigned char out[32]) {
    unsigned char msg[256]; size_t d=strlen(domain)+1;
    if(d+wire_n+previous_n>sizeof(msg))abort();
    memcpy(msg,domain,d);memcpy(msg+d,wire,wire_n);
    if(previous_n)memcpy(msg+d+wire_n,previous,previous_n);
    CCHmac(kCCHmacAlgSHA256,key,32,msg,d+wire_n+previous_n,out);
}
static int equal32(const unsigned char *a,const unsigned char *b){unsigned char diff=0;for(size_t i=0;i<32;i++)diff|=a[i]^b[i];return diff==0;}
int main(int argc,char **argv) {
    if((argc!=2&&argc!=3)||strlen(argv[1])>=sizeof(((struct sockaddr_un*)0)->sun_path))return 64;
    const char *mode=argc==3?argv[2]:"";
    const char *peer="NativeMacUpdater/peer/v2",*host="NativeMacUpdater/host-confirm/v2",*ready="NativeMacUpdater/helper-ready/v2";
    unsigned char key[32], challenge[80], response[64], confirm[32], receipt[32], expected[32], transcript[96];
    if(!read_all(0,key,32))return 65;
    int fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0)return 66;
    struct timeval tv={2,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
    int one=1;setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one));
    struct sockaddr_un a={0};a.sun_family=AF_UNIX;a.sun_len=sizeof(a);strlcpy(a.sun_path,argv[1],sizeof(a.sun_path));
    if(connect(fd,(struct sockaddr*)&a,sizeof(a))!=0)return 67;
    if(strncmp(mode,"candidate",9)==0){
        if(!read_all(fd,challenge,80))return 76;
        if(strcmp(mode,"candidate-refused")==0){
            challenge[0]^=0xA5;
            if(!write_all(fd,challenge,80)||!read_all(fd,transcript,80))return 78;
            challenge[0]^=0xA5^0x5A;
            return memcmp(challenge,transcript,80)==0?0:79;
        }
        if(strcmp(mode,"candidate-mismatch")==0)challenge[79]^=1;
        if(!write_all(fd,challenge,80))return 77;
        /* Candidate is still running when the helper verifies the ready message. */
        usleep(300000);return 0;
    }
    if(strncmp(mode,"initiator",9)==0){
        memset(challenge,0x41,32);memset(challenge+32,0x11,16);memset(challenge+48,0xA4,32);
        if(!write_all(fd,challenge,80)||!read_all(fd,response,64))return 71;
        mac(key,peer,challenge,80,response,32,expected);
        if(!equal32(response+32,expected))return 72;
        // An old host confirmation for the same challenge but a different helper nonce.
        if(strcmp(mode,"initiator-replay")==0)response[0]^=1;
        mac(key,host,challenge,80,response,64,confirm);
        if(strcmp(mode,"initiator-forged")==0)confirm[0]^=1;
        if(!write_all(fd,confirm,32)||!read_all(fd,receipt,32))return 73;
        memcpy(transcript,response,64);memcpy(transcript+64,confirm,32);
        mac(key,ready,challenge,80,transcript,96,expected);
        return equal32(receipt,expected)?0:74;
    }
    if(!read_all(fd,challenge,80))return 68;
    arc4random_buf(response,32);
    mac(key,peer,challenge,80,response,32,response+32);
    if(strcmp(mode,"slow-genuine")==0)usleep(2300000);
    if(strcmp(mode,"slow")==0){
        for(size_t i=0;i<64;i++){if(!write_all(fd,response+i,1))return 69;usleep(150000);}
    }else if(!write_all(fd,response,64))return 69;
    mac(key,host,challenge,80,response,64,expected);
    if(!read_all(fd,confirm,32)||!equal32(confirm,expected))return 70;
    if(strcmp(mode,"omit-ready")==0){usleep(2500000);return 0;}
    memcpy(transcript,response,64);memcpy(transcript+64,confirm,32);
    mac(key,ready,challenge,80,transcript,96,receipt);
    if(strcmp(mode,"forged-ready")==0)receipt[0]^=1;
    if(!write_all(fd,receipt,32))return 75;
    // Stay alive for the host's final live-code identity check.
    usleep(300000);return 0;
}
