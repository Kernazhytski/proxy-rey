#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "policy.h"

static union { unsigned int align; unsigned char data[4096]; } storage;
static PR_POLICY *const policy = (PR_POLICY *)storage.data;
static void reset(unsigned int fallback)
{
    memset(&storage, 0, sizeof(storage));
    policy->magic = PR_MAGIC;
    policy->bytes = sizeof(*policy);
    policy->fallback = fallback;
}
static void add(const wchar_t *path, unsigned int flags, unsigned short key)
{
    PR_RULE *rule = (PR_RULE *)(storage.data + policy->bytes);
    rule->chars = (unsigned short)wcslen(path);
    rule->keyChars = key;
    rule->flags = flags;
    memcpy(rule + 1, path, rule->chars * 2);
    policy->bytes += sizeof(*rule) + ((rule->chars * 2 + 3u) & ~3u);
    policy->count++;
}
static PR_PROCESS_PATH node(const wchar_t *path, const PR_PROCESS_PATH *parent, unsigned char root)
{
    PR_PROCESS_PATH result = {(const unsigned short *)path, (unsigned int)wcslen(path), parent, root};
    return result;
}
static int protected(const PR_PROCESS_PATH *n) { return PrProtected(policy, policy->bytes, n); }
int main(void)
{
    PR_PROCESS_PATH shell = node(L"SHELL.EXE", NULL, 1);
    PR_PROCESS_PATH app = node(L"CODEX.EXE", &shell, 0);
    PR_PROCESS_PATH child = node(L"PWSH.EXE", &app, 0);
    PR_PROCESS_PATH grandchild = node(L"CURL.EXE", &child, 0);
    PR_PROCESS_PATH independent = node(L"PWSH.EXE", &shell, 0);
    PR_PROCESS_PATH orphan = node(L"UNKNOWN.EXE", NULL, 0);
    reset(PR_DIRECT);
    add(L"CODEX.EXE", PR_PROTECTED | PR_CHILDREN, 0);
    assert(protected(&app) && protected(&child) && protected(&grandchild));
    assert(!protected(&independent) && !protected(&shell) && protected(&orphan));
    add(L"PWSH.EXE", PR_DIRECT, 0);
    assert(!protected(&child) && protected(&grandchild));
    reset(PR_PROTECTED);
    add(L"PWSH.EXE", PR_CHILDREN, 0);
    assert(!protected(&child) && !protected(&grandchild) && protected(&shell));
    reset(PR_DIRECT);
    add(L"CODEX.EXE", PR_PROTECTED, 0);
    assert(protected(&app) && !protected(&child) && !protected(&orphan));
    PR_PROCESS_PATH update = node(L"C:\\WINDOWSAPPS\\PKG_2.1.0.4_X64__ACME\\APP.EXE", &shell, 0);
    PR_PROCESS_PATH other = node(L"C:\\WINDOWSAPPS\\PKG_2.1.0.4_X64__OTHER\\APP.EXE", &shell, 0);
    add(L"C:\\WINDOWSAPPS\\PKG_1.0.0.0_X64__ACME\\APP.EXE", PR_PROTECTED, (unsigned short)wcslen(L"C:\\WINDOWSAPPS\\PKG_"));
    assert(protected(&update) && !protected(&other));
    assert(!PrValid(policy, policy->bytes - 1));
    policy->count++;
    assert(protected(&independent));
    puts("PASS: own, descendants, same image independently, direct/block defaults, exceptions, MSIX, incomplete ancestry and malformed policy");
    return 0;
}
