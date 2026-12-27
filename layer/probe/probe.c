// Throwaway: what do the wake primitives and syscall interception cost here?
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
static uint64_t ns(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000ull+t.tv_nsec;}
static void pin(int c){if(c<0)return;cpu_set_t s;CPU_ZERO(&s);CPU_SET(c,&s);sched_setaffinity(0,sizeof s,&s);}
static inline void relax(void){
#ifdef __aarch64__
 __asm__ volatile("isb");
#else
 __asm__ volatile("pause");
#endif
}
struct sh{ _Alignas(128) _Atomic uint32_t a; _Alignas(128) _Atomic uint32_t b; _Alignas(128) _Atomic uint32_t sa,sb;};
static int N=100000; static uint64_t spin_ns;
static void fw(_Atomic uint32_t*w,uint32_t v,_Atomic uint32_t*sl){
  if(spin_ns){uint64_t e=ns()+spin_ns;do{for(int i=0;i<16;i++){if(atomic_load_explicit(w,memory_order_acquire)!=v)return;relax();}}while(ns()<e);}
  atomic_store(sl,1);
  while(atomic_load(w)==v)syscall(SYS_futex,w,FUTEX_WAIT,v,0,0,0);
  atomic_store(sl,0);}
static void fk(_Atomic uint32_t*w,uint32_t v,_Atomic uint32_t*sl){atomic_store(w,v);if(atomic_load(sl))syscall(SYS_futex,w,FUTEX_WAKE,1,0,0,0);}
static int cmp(const void*a,const void*b){double x=*(double*)a,y=*(double*)b;return x<y?-1:x>y;}
static void rep(const char*n,int c0,int c1,double*r,int k){qsort(r,k,sizeof*r,cmp);printf("%-22s cpu %2d/%2d  min %.2f med %.2f max %.2f us\n",n,c0,c1,r[0],r[k/2],r[k-1]);fflush(stdout);}
static void futexpp(const char*n,int c0,int c1){double r[10];for(int k=0;k<10;k++){
  struct sh*s=mmap(0,4096,3,MAP_SHARED|MAP_ANONYMOUS,-1,0);
  pid_t p=fork();if(!p){pin(c1);for(uint32_t i=0;i<N;i++){fw(&s->a,i,&s->sa);fk(&s->b,i+1,&s->sb);}_exit(0);}
  pin(c0);usleep(1000);uint64_t t=ns();for(uint32_t i=0;i<N;i++){fk(&s->a,i+1,&s->sa);fw(&s->b,i,&s->sb);}
  r[k]=(ns()-t)/1e3/N;waitpid(p,0,0);cpu_set_t all;memset(&all,255,sizeof all);sched_setaffinity(0,sizeof all,&all);}
  rep(n,c0,c1,r,10);}
static void sockpp(const char*n,int kind,int c0,int c1){double r[10];for(int k=0;k<10;k++){
  int x[2],y[2];if(kind==0){pipe(x);pipe(y);}else{socketpair(AF_UNIX,SOCK_DGRAM,0,x);y[0]=x[0];y[1]=x[1];}
  // kind0: x: parent->child, y child->parent. kind1: socketpair
  int prd=kind?x[0]:y[0],pwr=kind?x[0]:x[1],crd=kind?x[1]:x[0],cwr=kind?x[1]:y[1];char c=0;
  pid_t p=fork();if(!p){pin(c1);for(int i=0;i<N;i++){read(crd,&c,1);write(cwr,&c,1);}_exit(0);}
  pin(c0);usleep(1000);uint64_t t=ns();for(int i=0;i<N;i++){write(pwr,&c,1);read(prd,&c,1);}
  r[k]=(ns()-t)/1e3/N;waitpid(p,0,0);close(x[0]);close(x[1]);if(!kind){close(y[0]);close(y[1]);}
  cpu_set_t all;memset(&all,255,sizeof all);sched_setaffinity(0,sizeof all,&all);}
  rep(n,c0,c1,r,10);}
#ifdef __aarch64__
static void sys(int s,siginfo_t*i,void*v){ucontext_t*u=v;u->uc_mcontext.regs[0]=u->uc_mcontext.regs[16]+1;}
extern char gs[],ge[];
__asm__(".text\n.balign 4096\n.globl gs\ngs:\nsvc #0x80\nret\n.balign 4096\n.globl ge\nge:\n");
static long raw(long n){register long x16 __asm__("x16")=n;register long x8 __asm__("x8")=172;register long x0 __asm__("x0")=0;register void*f __asm__("x9")=gs;__asm__ volatile("blr x9":"+r"(x0):"r"(x16),"r"(x8),"r"(f):"x30","cc","memory");return x0;}
#endif
int main(void){
  setvbuf(stdout,0,_IOLBF,0);
  uint64_t t=ns();for(int i=0;i<1000000;i++)syscall(SYS_getppid);printf("getppid %.0f ns\n",(ns()-t)/1e6);
  t=ns();for(int i=0;i<1000000;i++)ns();printf("clock_gettime %.0f ns\n",(ns()-t)/1e6);
  long nc=sysconf(_SC_NPROCESSORS_ONLN);
  int m[][2]={{-1,-1},{1,1},{1,2}};
  for(int i=0;i<3;i++){int a=m[i][0],b=m[i][1];if(b>=nc)continue;
    spin_ns=0;futexpp("futex",a,b);spin_ns=2000;futexpp("futex spin 2us",a,b);spin_ns=20000;futexpp("futex spin 20us",a,b);
    sockpp("pipe",0,a,b);sockpp("unix dgram",1,a,b);}
#ifdef __aarch64__
  static char sel;int r=prctl(59,1,0,0,&sel);printf("syscall user dispatch: %s\n",r?strerror(errno):"yes");if(!r)prctl(59,0,0,0,0);
  struct sigaction sa={.sa_sigaction=sys,.sa_flags=SA_SIGINFO|SA_NODEFER};sigaction(SIGSYS,&sa,0);
  uint64_t lo=(uint64_t)gs,hi=(uint64_t)ge;
  struct sock_filter f[]={
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)+4),
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(lo>>32),0,4),
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
    BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K,(uint32_t)lo,0,2),
    BPF_JUMP(BPF_JMP|BPF_JGT|BPF_K,(uint32_t)hi,1,0),
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP),
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
  struct sock_fprog pr={7,f};prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0);printf("seccomp install %d\n",(int)syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&pr));
  printf("raw(41)=%ld\n",raw(41));
  for(int k=0;k<5;k++){t=ns();for(int i=0;i<200000;i++)raw(i);printf("seccomp trap %.0f ns\n",(ns()-t)/2e5);}
  t=ns();for(int i=0;i<1000000;i++)syscall(SYS_getppid);printf("getppid with filter %.0f ns\n",(ns()-t)/1e6);
#endif
  return 0;}
