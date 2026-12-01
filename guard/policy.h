/* Shared, versioned wire format for the WFP general provider context.
 * Paths are counted UTF-16 strings, folded to uppercase before publication.
 * A rule with a package key also matches another version of that same MSIX.
 * No user-mode pointer is stored in this format.
 */
#pragma once
#define PR_MAGIC 0x31524b50u
#define PR_BROKER_MAGIC 0x31424b50u
typedef struct { unsigned int magic, pid; unsigned long long created; } PR_BROKER;
#define PR_MAX_BYTES (256u * 1024u)
#define PR_MAX_RULES 1024u
#define PR_DIRECT 0u
#define PR_PROTECTED 1u
#define PR_CHILDREN 2u
typedef struct { unsigned int magic, bytes, count, fallback; } PR_POLICY;
typedef struct { unsigned short chars, keyChars; unsigned int flags; } PR_RULE;

typedef struct PR_PROCESS_PATH {
    const unsigned short *path;
    unsigned int chars;
    const struct PR_PROCESS_PATH *parent;
    unsigned char completeRoot;
} PR_PROCESS_PATH;

static int PrSame(const unsigned short *a, unsigned int na, const unsigned short *b, unsigned int nb)
{
    unsigned int i;
    if (na != nb) return 0;
    for (i = 0; i < na; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

/* The management client supplies the path prefix through the first '_'
 * in a verified WindowsApps package folder. Only the four-part version
 * between that offset and the next '_' may vary. */
static int PrMatch(const PR_RULE *rule, const PR_PROCESS_PATH *node, int package)
{
    const unsigned short *path = (const unsigned short *)(rule + 1);
    unsigned int oldEnd, pos, part;
    if (!package) return PrSame(path, rule->chars, node->path, node->chars);
    if (!rule->keyChars || !(rule->flags & PR_PROTECTED) ||
        rule->keyChars >= node->chars ||
        !PrSame(path, rule->keyChars, node->path, rule->keyChars)) return 0;
    oldEnd = rule->keyChars;
    while (oldEnd < rule->chars && path[oldEnd] != '_') ++oldEnd;
    pos = rule->keyChars;
    for (part = 0; part < 4; ++part) {
        unsigned int digits = 0, number = 0;
        while (pos < node->chars && node->path[pos] >= '0' && node->path[pos] <= '9') {
            number = number * 10 + node->path[pos++] - '0';
            if (++digits > 5 || number > 65535) return 0;
        }
        if (!digits || pos == node->chars) return 0;
        if (part != 3 && node->path[pos++] != '.') return 0;
    }
    return oldEnd < rule->chars && node->path[pos] == '_' &&
        PrSame(path + oldEnd, rule->chars - oldEnd, node->path + pos, node->chars - pos);
}

static int PrValid(const PR_POLICY *policy, unsigned int size)
{
    unsigned int i, offset = sizeof(PR_POLICY);
    if (!policy || size < offset || size > PR_MAX_BYTES || policy->magic != PR_MAGIC ||
        policy->bytes != size || policy->count > PR_MAX_RULES || policy->fallback > 1) return 0;
    for (i = 0; i < policy->count; ++i) {
        const PR_RULE *rule;
        unsigned int span;
        if (size - offset < sizeof(PR_RULE)) return 0;
        rule = (const PR_RULE *)((const unsigned char *)policy + offset);
        span = sizeof(*rule) + (((unsigned int)rule->chars * 2 + 3) & ~3u);
        if (!rule->chars || rule->keyChars >= rule->chars || rule->flags > 3 || span > size - offset) return 0;
        offset += span;
    }
    return offset == size;
}

/* A confirmed own rule wins. Ancestors participate only if their rule is
 * inheritable. A missing link is fail-closed when it could change fallback. */
static int PrProtected(const PR_POLICY *policy, unsigned int size, const PR_PROCESS_PATH *node)
{
    unsigned int depth, i;
    int ambiguous = 0;
    if (!PrValid(policy, size)) return 1;
    for (depth = 0; depth < 256 && node; ++depth, node = node->parent) {
        const PR_RULE *exact = 0, *family = 0;
        unsigned int offset = sizeof(*policy);
        if (!node->chars) return 1;
        for (i = 0; i < policy->count; ++i) {
            const PR_RULE *rule = (const PR_RULE *)((const unsigned char *)policy + offset);
            if ((rule->flags & PR_CHILDREN) && ((rule->flags & PR_PROTECTED) != policy->fallback)) ambiguous = 1;
            if (PrMatch(rule, node, 0)) exact = rule;
            else if (PrMatch(rule, node, 1)) family = rule;
            offset += sizeof(*rule) + (((unsigned int)rule->chars * 2 + 3) & ~3u);
        }
        if (!exact) exact = family;
        if (exact && (depth == 0 || (exact->flags & PR_CHILDREN))) return (exact->flags & PR_PROTECTED) != 0;
        if (node->completeRoot) return policy->fallback;
    }
    return policy->fallback || ambiguous || depth == 0;
}
