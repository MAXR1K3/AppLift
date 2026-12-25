#import <Foundation/Foundation.h>
#include <CommonCrypto/CommonDigest.h>
#include <copyfile.h>
#include <sys/acl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// No source pathname is ever passed to a privileged recursive command.
// Test-only authority and fault injection are entirely absent from production.
static NSMutableDictionary *R;
static NSString *sessionPath, *receiptDirectory, *sharedPath, *fault;
static int workFD = -1, parentFD = -1, sourceFD = -1;
static BOOL committed = NO;
static NSString *allowedApplications = @"/Applications/";

__attribute__((noreturn)) static void stop(NSString *reason) {
    @throw [NSException exceptionWithName:@"AppLiftStop" reason:reason userInfo:nil];
}
static void need(BOOL condition, NSString *reason) { if (!condition) stop([reason stringByAppendingFormat:@" (errno=%d %s)", errno, strerror(errno)]); }
static NSData *json(NSDictionary *object) {
    NSError *e = nil;
    NSData *d = [NSJSONSerialization dataWithJSONObject:object options:NSJSONWritingSortedKeys error:&e];
    if (!d) stop(e.localizedDescription ?: @"JSON serialization failed");
    return d;
}
static void emit(NSDictionary *object) { NSData *d=json(object); fwrite(d.bytes,1,d.length,stdout); fputc('\n',stdout); fflush(stdout); }
static NSString *sha(NSData *data) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(data.bytes,(CC_LONG)data.length,digest);
    NSMutableString *s=[NSMutableString string]; for (int i=0;i<CC_SHA256_DIGEST_LENGTH;i++) [s appendFormat:@"%02x",digest[i]]; return s;
}
static void writeAll(int fd, const void *bytes, size_t length) {
    const char *p=bytes; while(length) { ssize_t n=write(fd,p,length); if(n<0&&errno==EINTR)continue; need(n>0,@"write failed"); p+=n;length-=(size_t)n; }
}
static void syncFD(int fd) { need(fsync(fd)==0,@"fsync failed"); }
static BOOL noACL(int fd) {
    errno=0; acl_t a=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if(!a) return errno==ENOENT || errno==ENOATTR;
    acl_entry_t entry; BOOL empty=acl_get_entry(a,ACL_FIRST_ENTRY,&entry)!=0; acl_free(a); return empty;
}
static void clearACL(int fd) {
    acl_t a=acl_init(0); need(a!=NULL,@"acl_init failed"); int rc=acl_set_fd_np(fd,a,ACL_TYPE_EXTENDED); acl_free(a);
    need(rc==0&&noACL(fd),@"cannot clear inherited ACL");
}
static int openDirectory(NSString *path) {
    need([path hasPrefix:@"/"],@"absolute directory required");
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC); need(fd>=0,@"open root failed");
    NSArray *parts=[path componentsSeparatedByString:@"/"];
    for(NSUInteger i=1;i<parts.count;i++) {
        NSString *part=parts[i]; if(!part.length && i==parts.count-1)continue;
        need(part.length&&![part isEqual:@"."]&&![part isEqual:@".."],@"ambiguous directory component");
        int next=openat(fd,part.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        close(fd); need(next>=0,@"directory is absent, not a directory, or a symlink"); fd=next;
    }
    return fd;
}
static struct stat statFD(int fd) { struct stat s; need(fstat(fd,&s)==0,@"fstat failed");return s; }
static NSString *fingerprint(struct stat s) {
    return [NSString stringWithFormat:@"%u:%llu:%u:%u:%u:%lld:%lld.%09ld:%lld.%09ld",(unsigned)s.st_dev,(unsigned long long)s.st_ino,(unsigned)s.st_mode,(unsigned)s.st_uid,(unsigned)s.st_gid,(long long)s.st_size,(long long)s.st_mtimespec.tv_sec,s.st_mtimespec.tv_nsec,(long long)s.st_ctimespec.tv_sec,s.st_ctimespec.tv_nsec];
}
static BOOL same(struct stat a,struct stat b) { return [fingerprint(a) isEqual:fingerprint(b)]; }
static BOOL sameNode(struct stat a,struct stat b) { return a.st_dev==b.st_dev&&a.st_ino==b.st_ino; }
static NSArray<NSString*> *names(int fd) {
    int scan=openat(fd,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);need(scan>=0,@"open directory scan failed");
    DIR *d=fdopendir(scan);need(d!=NULL,@"fdopendir failed");NSMutableArray *result=[NSMutableArray array];
    struct dirent *e; errno=0;
    while((e=readdir(d))) {
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        NSString *name=[[NSString alloc] initWithBytes:e->d_name length:strlen(e->d_name) encoding:NSUTF8StringEncoding];
        if(!name){closedir(d);stop(@"unsupported non-UTF8 filename");}
        [result addObject:name]; errno=0;
    }
    int err=errno;closedir(d);need(!err,@"readdir failed");
    return [result sortedArrayUsingSelector:@selector(compare:)];
}
static void validateMode(struct stat s) {
    need(!(s.st_mode&(S_ISUID|S_ISGID|S_ISVTX)),@"special permission bits are unsupported");
}
static BOOL allowedAttribute(NSString *name) {
    return [@[@"com.apple.quarantine",@"com.apple.ResourceFork",@"com.apple.FinderInfo",@"com.apple.TextEncoding"] containsObject:name] || [name hasPrefix:@"com.apple.cs."];
}
static void copyAttributes(int src,int dst) {
    ssize_t count=flistxattr(src,NULL,0,0);need(count>=0&&count<=1024*1024,@"cannot enumerate xattrs");
    if(!count)return; char *buffer=malloc((size_t)count);need(buffer!=NULL,@"xattr allocation failed");
    ssize_t got=flistxattr(src,buffer,(size_t)count,0);if(got!=count){free(buffer);stop(@"source xattrs changed");}
    for(ssize_t offset=0;offset<count;) {
        const char *key=buffer+offset; size_t length=strnlen(key,(size_t)(count-offset));need(length<(size_t)(count-offset),@"invalid xattr list");offset+=(ssize_t)length+1;
        NSString *name=[NSString stringWithUTF8String:key];need(name!=nil,@"unsupported xattr name");
        // Never mint security-policy metadata on a root-created copy.
        if([@[@"com.apple.provenance",@"com.apple.macl",@"com.apple.rootless"] containsObject:name])continue;
        need(allowedAttribute(name),[NSString stringWithFormat:@"unsupported extended attribute: %@",name]);
        ssize_t size=fgetxattr(src,key,NULL,0,0,0);need(size>=0&&size<=16*1024*1024,@"unsupported xattr size");
        void *value=malloc((size_t)size+1);need(value!=NULL,@"xattr allocation failed");
        ssize_t actual=fgetxattr(src,key,value,(size_t)size,0,0);
        if(actual!=size){free(value);free(buffer);stop(@"source xattr changed while copying");}
        int rc=fsetxattr(dst,key,value,(size_t)size,0,0);free(value);need(rc==0,@"cannot copy supported xattr");
    }
    free(buffer);
}
static void finishMetadata(int dst,struct stat original) {
    clearACL(dst);
    struct stat actual=statFD(dst);
    if(actual.st_uid!=original.st_uid||actual.st_gid!=original.st_gid)need(fchown(dst,original.st_uid,original.st_gid)==0,@"cannot preserve original ownership");
    need(fchmod(dst,original.st_mode&0777)==0,@"cannot preserve ordinary permissions");
    struct timeval times[2]={{original.st_atimespec.tv_sec,(suseconds_t)(original.st_atimespec.tv_nsec/1000)},{original.st_mtimespec.tv_sec,(suseconds_t)(original.st_mtimespec.tv_nsec/1000)}};
    need(futimes(dst,times)==0,@"cannot preserve timestamps");syncFD(dst);
}
// FD-relative traversal. Regular files and directories are pinned and rechecked;
// symlinks are copied without following them, and checked only in protected staging.
static void walk(int src,int dst,NSString *relative,NSMutableDictionary *manifest,BOOL copying) {
    struct stat before=statFD(src);validateMode(before);need(noACL(src),@"source extended ACL requires manual handling");
    manifest[relative]=fingerprint(before);
    NSArray *children=names(src);
    for(NSString *name in children) {
        struct stat entry;need(fstatat(src,name.fileSystemRepresentation,&entry,AT_SYMLINK_NOFOLLOW)==0,@"source entry disappeared");validateMode(entry);
        NSString *rel=[relative stringByAppendingPathComponent:name];
        if(S_ISDIR(entry.st_mode)) {
            int in=openat(src,name.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);need(in>=0,@"cannot pin source directory");need(same(entry,statFD(in)),@"source directory replaced before open");
            int out=-1;
            if(copying){need(mkdirat(dst,name.fileSystemRepresentation,0700)==0,@"destination directory collision");out=openat(dst,name.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);need(out>=0,@"cannot pin destination directory");}
            walk(in,out,rel,manifest,copying);if(copying){copyAttributes(in,out);finishMetadata(out,entry);close(out);}close(in);
        } else if(S_ISREG(entry.st_mode)) {
            int in=openat(src,name.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);need(in>=0,@"cannot pin source file");struct stat opened=statFD(in);need(S_ISREG(opened.st_mode)&&same(entry,opened),@"source file replaced before open");need(noACL(in),@"source file ACL requires manual handling");
            manifest[rel]=fingerprint(opened);
            if(copying){int out=openat(dst,name.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);need(out>=0,@"destination file collision");need(fcopyfile(in,out,NULL,COPYFILE_DATA)==0,@"file content copy failed");copyAttributes(in,out);finishMetadata(out,opened);close(out);}
            need(same(opened,statFD(in)),@"source file changed during copy");close(in);
        } else if(S_ISLNK(entry.st_mode)) {
            char text[PATH_MAX+1];ssize_t n=readlinkat(src,name.fileSystemRepresentation,text,PATH_MAX);need(n>0&&n<PATH_MAX,@"unsupported symbolic link");text[n]=0;
            NSString *target=[[NSString alloc] initWithBytes:text length:(NSUInteger)n encoding:NSUTF8StringEncoding];need(target!=nil&&![target hasPrefix:@"/"],@"absolute symbolic links are unsupported");
            manifest[rel]=[fingerprint(entry) stringByAppendingFormat:@":%@",target];
            if(copying)need(symlinkat(text,dst,name.fileSystemRepresentation)==0,@"symbolic link copy failed");
            struct stat again;need(fstatat(src,name.fileSystemRepresentation,&again,AT_SYMLINK_NOFOLLOW)==0&&same(entry,again),@"symbolic link changed during copy");
        } else stop(@"device, FIFO, socket or unsupported source node");
    }
    need([children isEqual:names(src)]&&same(before,statFD(src)),@"source directory changed during scan");
}
static NSDictionary *manifestFD(int fd) { NSMutableDictionary *m=[NSMutableDictionary dictionary];walk(fd,-1,@".",m,NO);return m; }
static void copyApp(int src,int workspace,NSString *name) {
    need(mkdirat(workspace,name.fileSystemRepresentation,0700)==0,@"app copy collision");int dst=openat(workspace,name.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);need(dst>=0,@"cannot open copied app");
    struct stat original=statFD(src);NSMutableDictionary *m=[NSMutableDictionary dictionary];walk(src,dst,@".",m,YES);copyAttributes(src,dst);finishMetadata(dst,original);close(dst);syncFD(workspace);
}
static void checkProtectedApp(NSString *path) {
    NSString *prefix=[path stringByAppendingString:@"/"];
    NSDirectoryEnumerator *enumerator=[[NSFileManager defaultManager] enumeratorAtPath:path];
    for(NSString *rel in enumerator) {
        NSString *p=[path stringByAppendingPathComponent:rel];struct stat s;need(lstat(p.fileSystemRepresentation,&s)==0,@"staged object disappeared");validateMode(s);
        if(S_ISLNK(s.st_mode)){char resolved[PATH_MAX];need(realpath(p.fileSystemRepresentation,resolved)!=NULL,@"dangling staged link");NSString *r=[NSString stringWithUTF8String:resolved];need([r hasPrefix:prefix],@"staged link escapes application");}
        else need(S_ISREG(s.st_mode)||S_ISDIR(s.st_mode),@"unsupported staged node");
    }
    NSBundle *bundle=[NSBundle bundleWithPath:path];NSString *executable=bundle.executablePath;
    need(bundle!=nil&&[executable hasPrefix:prefix]&&[[NSFileManager defaultManager] isExecutableFileAtPath:executable],@"invalid application bundle or executable");
}
static void atomicJSON(int dir,NSString *name,NSDictionary *object,mode_t mode) {
    NSString *temp=[NSString stringWithFormat:@".next-%@",[NSUUID UUID].UUIDString];int fd=openat(dir,temp.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);need(fd>=0,@"journal create failed");
    NSData *bytes=json(object);writeAll(fd,bytes.bytes,bytes.length);need(fchmod(fd,mode)==0,@"journal chmod failed");syncFD(fd);close(fd);
    need(renameat(dir,temp.fileSystemRepresentation,dir,name.fileSystemRepresentation)==0,@"journal publish failed");syncFD(dir);
}
static void journal(NSString *phase) {
    if(workFD<0)return;NSMutableDictionary *d=[R mutableCopy];d[@"phase"]=phase;d[@"private_session"]=sessionPath?:@"";atomicJSON(workFD,@"journal.json",d,0600);
}
static void probeSwap(int dir) {
    const char *a=".swap-probe-a",*b=".swap-probe-b";int fa=openat(dir,a,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600),fb=openat(dir,b,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);need(fa>=0&&fb>=0,@"swap probe create failed");writeAll(fa,"A",1);writeAll(fb,"B",1);syncFD(fa);syncFD(fb);struct stat sa=statFD(fa),sb=statFD(fb);close(fa);close(fb);
    need(renameatx_np(dir,a,dir,b,RENAME_SWAP)==0,@"RENAME_SWAP unsupported");int x=openat(dir,a,O_RDONLY|O_NOFOLLOW),y=openat(dir,b,O_RDONLY|O_NOFOLLOW);need(x>=0&&y>=0,@"swap probe lost an object");char cx=0,cy=0;need(read(x,&cx,1)==1&&read(y,&cy,1)==1&&cx=='B'&&cy=='A'&&sameNode(statFD(x),sb)&&sameNode(statFD(y),sa),@"filesystem does not implement true exchange");close(x);close(y);need(unlinkat(dir,a,0)==0&&unlinkat(dir,b,0)==0,@"probe cleanup failed");syncFD(dir);
}
static void checkpoint(NSString *point) {
#ifdef APPLIFT_TESTING
    if([fault isEqual:point])_exit(77);
#else
    (void)point;
#endif
}
static int runCommand(NSString *executable,NSArray<NSString*> *arguments) {
    NSTask *task=[NSTask new];task.executableURL=[NSURL fileURLWithPath:executable];task.arguments=arguments;task.currentDirectoryURL=[NSURL fileURLWithPath:@"/"];task.environment=@{@"PATH":@"/usr/bin:/bin:/usr/sbin:/sbin",@"HOME":@"/var/root",@"LC_ALL":@"C",@"TMPDIR":sessionPath,@"CODESIGN_ALLOCATE":@"/usr/bin/codesign_allocate"};
    int log=openat(workFD,"commands.log",O_WRONLY|O_CREAT|O_APPEND|O_NOFOLLOW|O_CLOEXEC,0600);need(log>=0,@"command log create failed");NSFileHandle *handle=[[NSFileHandle alloc] initWithFileDescriptor:log closeOnDealloc:YES];task.standardOutput=handle;task.standardError=handle;
    NSError *error=nil;need([task launchAndReturnError:&error],error.localizedDescription?:@"system command launch failed");[task waitUntilExit];[handle synchronizeFile];[handle closeFile];return task.terminationStatus;
}
static BOOL noQuarantine(NSString *path) {
    NSMutableArray *all=[NSMutableArray arrayWithObject:path];NSDirectoryEnumerator *e=[[NSFileManager defaultManager] enumeratorAtPath:path];for(NSString *r in e)[all addObject:[path stringByAppendingPathComponent:r]];
    for(NSString *p in all){errno=0;ssize_t n=getxattr(p.fileSystemRepresentation,"com.apple.quarantine",NULL,0,0,XATTR_NOFOLLOW);if(n>=0||errno!=ENOATTR)return NO;}return YES;
}
static void syncTree(int dir) {
    for(NSString *name in names(dir)) {
        struct stat st;need(fstatat(dir,name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)==0,@"prepared entry missing during flush");
        if(S_ISLNK(st.st_mode))continue;
        int fd=openat(dir,name.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|(S_ISDIR(st.st_mode)?O_DIRECTORY:0));need(fd>=0,@"cannot pin prepared entry for flush");
        if(S_ISDIR(st.st_mode))syncTree(fd);else need(S_ISREG(st.st_mode),@"unexpected prepared node during flush");
        syncFD(fd);close(fd);
    }
    syncFD(dir);
}
static void secureWorkspace(NSString *shared) {
    sharedPath=shared;int fd=openDirectory(shared);struct stat st=statFD(fd);need(st.st_uid==geteuid()&&(st.st_mode&S_ISVTX)&&noACL(fd),@"Shared must be owned by executor, sticky, and free of extended ACL");
    NSString *uuid=[NSUUID UUID].UUIDString;NSString *name=[@"AppLift-" stringByAppendingString:uuid];need(mkdirat(fd,name.fileSystemRepresentation,0700)==0,@"workspace collision");workFD=openat(fd,name.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);need(workFD>=0,@"workspace open failed");clearACL(workFD);need(fchmod(workFD,0700)==0,@"workspace protect failed");struct stat ws=statFD(workFD);need(ws.st_uid==geteuid()&&(ws.st_mode&0777)==0700,@"workspace permissions invalid");close(fd);
    sessionPath=[shared stringByAppendingPathComponent:name];receiptDirectory=[shared stringByAppendingPathComponent:[@"AppLiftReceipt-" stringByAppendingString:uuid]];
    R[@"session"]=sessionPath;R[@"backup"]=[sessionPath stringByAppendingPathComponent:@"Backup.app"];R[@"displaced"]=[sessionPath stringByAppendingPathComponent:@"Prepared.app"];R[@"receipt_path"]=[receiptDirectory stringByAppendingPathComponent:@"receipt.json"];
    struct statfs fs;need(fstatfs(workFD,&fs)==0&&!strcmp(fs.f_fstypename,"apfs"),@"only verified APFS volumes are supported");probeSwap(workFD);journal(@"workspace-created");emit(@{@"event":@"started",@"request_id":R[@"request_id"],@"session":sessionPath});
}
static unsigned long long integer(NSString *text) {
    need(text.length&&[text rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location==NSNotFound,@"identity must be unsigned decimal");
    const char *p=text.UTF8String;for(const char *q=p;*q;q++)need(*q>='0'&&*q<='9',@"identity must contain ASCII digits");errno=0;char *end=NULL;unsigned long long n=strtoull(p,&end,10);need(!errno&&end&&!*end,@"identity overflow");return n;
}
static void runTransaction(NSString *operation,NSString *target,NSDictionary *expected,NSString *shared,BOOL selfTest) {
    R[@"target"]=target;NSString *parent=[target stringByDeletingLastPathComponent],*leaf=target.lastPathComponent;
    if(!selfTest){need([target hasPrefix:allowedApplications]&&[leaf hasSuffix:@".app"],@"target must be below /Applications and end in .app");for(NSString *part in [[target substringFromIndex:1] componentsSeparatedByString:@"/"])need(part.length&&![part isEqual:@"."]&&![part isEqual:@".."],@"ambiguous target path");}
    parentFD=openDirectory(parent);struct stat parentStat=statFD(parentFD);
    sourceFD=openat(parentFD,leaf.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);need(sourceFD>=0,@"target is not a real directory");struct stat sourceStat=statFD(sourceFD);
    if(!selfTest){need((unsigned long long)(uint32_t)sourceStat.st_dev==integer(expected[@"--expected-device"])&&(unsigned long long)sourceStat.st_ino==integer(expected[@"--expected-inode"]),@"selected source identity mismatch");need((unsigned long long)(uint32_t)parentStat.st_dev==integer(expected[@"--expected-parent-device"])&&(unsigned long long)parentStat.st_ino==integer(expected[@"--expected-parent-inode"]),@"selected parent identity mismatch");}
    R[@"source_dev"]=@((uint32_t)sourceStat.st_dev);R[@"source_inode"]=@(sourceStat.st_ino);R[@"parent_dev"]=@((uint32_t)parentStat.st_dev);R[@"parent_inode"]=@(parentStat.st_ino);
    secureWorkspace(shared);need(statFD(workFD).st_dev==parentStat.st_dev,@"atomic exchange requires same filesystem");
    NSDictionary *baseline=manifestFD(sourceFD);journal(@"copy-intent");copyApp(sourceFD,workFD,@"Backup.app");need([baseline isEqual:manifestFD(sourceFD)],@"source changed during backup");
    NSString *backup=R[@"backup"];checkProtectedApp(backup);int backupFD=openat(workFD,"Backup.app",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);need(backupFD>=0,@"cannot open protected backup");copyApp(backupFD,workFD,@"Prepared.app");close(backupFD);NSString *prepared=[sessionPath stringByAppendingPathComponent:@"Prepared.app"];checkProtectedApp(prepared);journal(@"copied");checkpoint(@"after-copy");
#ifdef APPLIFT_TESTING
    if([fault isEqual:@"nested-mutation"]){int f=openat(sourceFD,"Contents/mutation",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);need(f>=0,@"test mutation failed");writeAll(f,"changed",7);close(f);}
    if([fault isEqual:@"replace-source"]){NSString *saved=[leaf stringByAppendingString:@".raced"];need(renameat(parentFD,leaf.fileSystemRepresentation,parentFD,saved.fileSystemRepresentation)==0,@"test replace failed");need(mkdirat(parentFD,leaf.fileSystemRepresentation,0700)==0,@"test replacement create failed");}
#endif
    NSArray *arguments=[operation isEqual:@"bypass"]?@[@"-rd",@"com.apple.quarantine",prepared]:@[@"--force",@"--deep",@"--sign",@"-",prepared];
    int code=runCommand([operation isEqual:@"bypass"]?@"/usr/bin/xattr":@"/usr/bin/codesign",arguments);need(code==0,[NSString stringWithFormat:@"system operation exited %d; see private commands.log",code]);
    if([operation isEqual:@"bypass"]){need(noQuarantine(prepared),@"quarantine readback failed");R[@"quarantine_verified"]=@YES;}
    else {need(runCommand(@"/usr/bin/codesign",@[@"--verify",@"--deep",@"--strict",@"--verbose=2",prepared])==0,@"strict signature verification failed");R[@"signature_verified"]=@YES;}
    checkProtectedApp(prepared);need([baseline isEqual:manifestFD(sourceFD)],@"source content or metadata changed before commit");struct stat named;need(fstatat(parentFD,leaf.fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW)==0&&S_ISDIR(named.st_mode)&&sameNode(named,sourceStat),@"source name was replaced before commit");
    int preparedFD=openat(workFD,"Prepared.app",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);need(preparedFD>=0,@"cannot pin prepared app");syncTree(preparedFD);struct stat published=statFD(preparedFD);close(preparedFD);R[@"published_device"]=@((uint32_t)published.st_dev);R[@"published_inode"]=@(published.st_ino);journal(@"commit-intent");syncFD(workFD);syncFD(parentFD);checkpoint(@"before-swap");
#ifdef APPLIFT_TESTING
    if([fault isEqual:@"rename-failure"])stop(@"injected rename failure");
    if([fault isEqual:@"postcheck-race"]){NSString *saved=[leaf stringByAppendingString:@".raced"];need(renameat(parentFD,leaf.fileSystemRepresentation,parentFD,saved.fileSystemRepresentation)==0,@"test race rename failed");need(mkdirat(parentFD,leaf.fileSystemRepresentation,0700)==0,@"test race create failed");}
#endif
    need(renameatx_np(workFD,"Prepared.app",parentFD,leaf.fileSystemRepresentation,RENAME_SWAP)==0,@"atomic exchange failed; no overwrite fallback");committed=YES;R[@"committed"]=@YES;checkpoint(@"after-swap");syncFD(parentFD);syncFD(workFD);
    struct stat displaced,installed;BOOL match=fstatat(workFD,"Prepared.app",&displaced,AT_SYMLINK_NOFOLLOW)==0&&sameNode(displaced,sourceStat)&&fstatat(parentFD,leaf.fileSystemRepresentation,&installed,AT_SYMLINK_NOFOLLOW)==0&&sameNode(installed,published);
    R[@"original_identity_match"]=@(match);need(match,@"post-exchange identity conflict: all objects preserved; no automatic rollback");R[@"status"]=@"applied";R[@"message"]=@"protected staging verified and atomically exchanged; original retained privately";journal(@"committed");
    close(sourceFD);sourceFD=-1;close(parentFD);parentFD=-1;
}
static void publishResult(void) {
    if(workFD>=0){atomicJSON(workFD,@"receipt.json",R,0600);journal(committed?@"complete-or-conflicted":@"failed-before-commit");
        int shared=openDirectory(sharedPath);NSString *name=receiptDirectory.lastPathComponent;need(mkdirat(shared,name.fileSystemRepresentation,0700)==0,@"receipt directory collision");int receipt=openat(shared,name.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);need(receipt>=0,@"receipt directory open failed");clearACL(receipt);
        NSDictionary *publicResult=@{@"protocol":@1,@"request_id":R[@"request_id"],@"effective_uid":@(geteuid()),@"status":R[@"status"],@"committed":R[@"committed"],@"result_sha256":sha(json(R))};
        atomicJSON(receipt,@"receipt.json",publicResult,0644);need(fchmod(receipt,0755)==0,@"public receipt permissions failed");syncFD(receipt);syncFD(shared);close(receipt);close(shared);
        // Backup, displaced objects, journal and command logs never become public.
        need((statFD(workFD).st_mode&0777)==0700&&noACL(workFD),@"private workspace permissions changed");
    }
    emit(R);
}
#ifndef APPLIFT_TESTING
static void makeFixture(NSString *base) {
    NSFileManager *fm=[NSFileManager defaultManager];NSString *app=[base stringByAppendingPathComponent:@"Fixture.app"];NSError *e=nil;
    need([fm createDirectoryAtPath:[app stringByAppendingPathComponent:@"Contents/MacOS"] withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:&e],@"self-test fixture directory failed");
    NSDictionary *plist=@{@"CFBundleExecutable":@"Demo",@"CFBundleIdentifier":@"local.applift.root-self-test",@"CFBundlePackageType":@"APPL"};NSData *data=[NSPropertyListSerialization dataWithPropertyList:plist format:NSPropertyListXMLFormat_v1_0 options:0 error:&e];need(data!=nil&&[data writeToFile:[app stringByAppendingPathComponent:@"Contents/Info.plist"] options:NSDataWritingWithoutOverwriting error:&e],@"self-test plist failed");
    NSString *resources=[app stringByAppendingPathComponent:@"Contents/Resources"];need([fm createDirectoryAtPath:resources withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:&e],@"self-test resources failed");
    NSString *large=[resources stringByAppendingPathComponent:@"LargeFile.bin"];int largeFD=open(large.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);need(largeFD>=0,@"large self-test fixture create failed");char block[65536]={0};for(int i=0;i<256;i++)writeAll(largeFD,block,sizeof(block));syncFD(largeFD);need(close(largeFD)==0,@"large fixture close failed");
    NSData *binary=[NSData dataWithContentsOfFile:@"/usr/bin/true" options:0 error:&e];NSString *exe=[app stringByAppendingPathComponent:@"Contents/MacOS/Demo"];need(binary!=nil&&[binary writeToFile:exe options:NSDataWritingWithoutOverwriting error:&e],@"self-test executable failed");need(chmod(exe.fileSystemRepresentation,0755)==0,@"self-test chmod failed");const char *quarantine="0083;00000000;AppLift;";need(setxattr(app.fileSystemRepresentation,"com.apple.quarantine",quarantine,strlen(quarantine),0,0)==0,@"self-test quarantine failed");
}
#endif
static NSDictionary *parse(int argc,const char **argv) {
    NSMutableDictionary *d=[NSMutableDictionary dictionary];
    for(int i=1;i<argc;i++){NSString *key=[NSString stringWithUTF8String:argv[i]];need(key!=nil&&d[key]==nil,@"duplicate or invalid argument");if([key isEqual:@"--self-test"]){d[key]=@YES;continue;}need(i+1<argc,@"missing argument value");NSString *value=[NSString stringWithUTF8String:argv[++i]];need(value!=nil,@"non-UTF8 argument");d[key]=value;}
    NSSet *allowed=[NSSet setWithArray:@[@"--self-test",@"--operation",@"--target",@"--request-id",@"--expected-device",@"--expected-inode",@"--expected-parent-device",@"--expected-parent-inode"]];
#ifdef APPLIFT_TESTING
    allowed=[allowed setByAddingObjectsFromArray:@[@"--sandbox-root",@"--fault"]];
#endif
    for(NSString *key in d)need([allowed containsObject:key],@"unknown or production-forbidden flag");
    NSString *request=d[@"--request-id"];NSUUID *uuid=request?[[NSUUID alloc] initWithUUIDString:request]:nil;need(uuid!=nil&&[uuid.UUIDString caseInsensitiveCompare:request]==NSOrderedSame,@"canonical UUID request-id required");R[@"request_id"]=request;
    if(d[@"--self-test"]){need(d.count==2,@"self-test accepts only request-id");return d;}
    need([@[@"bypass",@"resign"] containsObject:d[@"--operation"]],@"only bypass and resign operations allowed");
    for(NSString *key in @[@"--target",@"--expected-device",@"--expected-inode",@"--expected-parent-device",@"--expected-parent-inode"])need(d[key]!=nil,@"missing required target identity");
    return d;
}
int main(int argc,const char **argv) { @autoreleasepool {
    R=[@{@"protocol":@1,@"request_id":@"",@"status":@"failed",@"operation":@"",@"effective_uid":@(geteuid()),@"target":@"",@"session":@"",@"backup":@"",@"displaced":@"",@"receipt_path":@"",@"published_device":@0,@"published_inode":@0,@"committed":@NO,@"original_identity_match":@NO,@"quarantine_verified":@NO,@"signature_verified":@NO,@"message":@"not started"} mutableCopy];
    @try {
        NSDictionary *args=parse(argc,argv);BOOL selfTest=args[@"--self-test"]!=nil;
#ifdef APPLIFT_TESTING
        NSString *sandbox=args[@"--sandbox-root"];fault=args[@"--fault"];need(geteuid()!=0,@"testing binary must never run as root");need(sandbox.length&&!selfTest,@"testing requires explicit non-root sandbox");
        NSString *target=args[@"--target"],*apps=[[sandbox stringByAppendingPathComponent:@"Applications"] stringByAppendingString:@"/"];need([target hasPrefix:apps],@"test target outside sandbox");allowedApplications=apps;R[@"operation"]=args[@"--operation"];runTransaction(args[@"--operation"],target,args,[sandbox stringByAppendingPathComponent:@"Shared"],NO);
#else
        need(geteuid()==0,@"production helper requires effective uid 0");
        if(selfTest){R[@"operation"]=@"self-test";secureWorkspace(@"/Users/Shared");NSString *fixtureRoot=[sessionPath stringByAppendingPathComponent:@"Fixtures"];need(mkdirat(workFD,"Fixtures",0700)==0,@"self-test fixture parent failed");makeFixture(fixtureRoot);NSString *target=[fixtureRoot stringByAppendingPathComponent:@"Fixture.app"];close(workFD);workFD=-1;
            runTransaction(@"bypass",target,@{},@"/Users/Shared",YES);need([R[@"quarantine_verified"] boolValue],@"bypass self-test failed");close(workFD);workFD=-1;committed=NO;R[@"committed"]=@NO;R[@"original_identity_match"]=@NO;runTransaction(@"resign",target,@{},@"/Users/Shared",YES);need([R[@"signature_verified"] boolValue],@"resign self-test failed");R[@"quarantine_verified"]=@YES;struct stat largeStat;need(stat([[target stringByAppendingPathComponent:@"Contents/Resources/LargeFile.bin"] fileSystemRepresentation],&largeStat)==0,@"large self-test readback failed");R[@"self_test_large_file_bytes"]=@(largeStat.st_size);R[@"message"]=[NSString stringWithFormat:@"self-test passed: %lld-byte fixture copied and verified under uid=%u",(long long)largeStat.st_size,(unsigned)geteuid()];
        } else {R[@"operation"]=args[@"--operation"];R[@"target"]=args[@"--target"];runTransaction(args[@"--operation"],args[@"--target"],args,@"/Users/Shared",NO);}
#endif
    } @catch(NSException *e) { R[@"status"]=committed?@"conflict":@"failed";R[@"committed"]=@(committed);R[@"message"]=e.reason?:@"helper failed"; }
    @try {publishResult();} @catch(NSException *e){R[@"status"]=committed?@"conflict":@"failed";R[@"message"]=[@"receipt or durability failure: " stringByAppendingString:e.reason?:@""];emit(R);}
    if(sourceFD>=0)close(sourceFD);if(parentFD>=0)close(parentFD);if(workFD>=0)close(workFD);
    return [R[@"status"] isEqual:@"applied"]?0:1;
} }
