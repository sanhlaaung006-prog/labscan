// LabScope Mobile — Node engine shim (JNI).
// Loads into the LabScope Android app and runs the real Node.js engine
// (nodejs-mobile libnode.so, Node 22.9) on a dedicated Java thread.
// Adapted from the nodejs-mobile embedding API (node::Start) — same entry
// point Node's own main() calls on every platform.
#include <jni.h>
#include "node.h"

extern "C" {
int chdir(const char* path);
int mkdir(const char* path, unsigned int mode);
int setenv(const char* name, const char* value, int overwrite);
}

static void cat(char* dst, unsigned cap, const char* a, const char* b) {
  unsigned i = 0;
  for (; a[i] && i + 1 < cap; i++) dst[i] = a[i];
  for (unsigned j = 0; b[j] && i + 1 < cap; j++, i++) dst[i] = b[j];
  dst[i] = 0;
}

extern "C" JNIEXPORT jint JNICALL
Java_io_labscope_Engine_startNode(JNIEnv* env, jclass, jstring jwork, jobjectArray jargs) {
  const char* work = env->GetStringUTFChars(jwork, nullptr);
  if (work == nullptr) return 2;

  chdir(work);
  setenv("HOME", work, 1);

  char tmp[576];
  cat(tmp, sizeof tmp, work, "/tmp");
  mkdir(tmp, 0700);
  setenv("TMPDIR", tmp, 1);

  jsize n = env->GetArrayLength(jargs);
  if (n < 1 || n > 62) n = 1;
  char* argv[64];
  int argc = 0;
  for (jsize i = 0; i < n; i++) {
    auto js = (jstring)env->GetObjectArrayElement(jargs, i);
    if (js == nullptr) continue;
    const char* s = env->GetStringUTFChars(js, nullptr);
    if (s == nullptr) continue;
    argv[argc++] = const_cast<char*>(s);
  }

  return node::Start(argc, argv);
}
