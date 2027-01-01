// Exercises the C API against tests/e2e/run.sh without needing a terminal.
//
//   ovpn-smoke <profile.ovpn> <username> <password> [stop-after-seconds]
//
// Prints every event and exits after the session ends. Without root the
// session gets through TLS, authentication and the server push, then fails
// creating the utun interface (TUN_IFACE_CREATE / TUN_SETUP_FAILED).

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libopenvpn.h"

static void on_event(void *context, const char *event_json)
{
    (void)context;
    printf("event %s\n", event_json);
    fflush(stdout);
}

static void on_log(void *context, const char *line)
{
    (void)context;
    if (getenv("SMOKE_LOG"))
        fprintf(stderr, "log   %s\n", line);
}

#ifdef _WIN32
static DWORD WINAPI stop_later(LPVOID argument)
{
    void **values = (void **)argument;
    Sleep((DWORD)(intptr_t)values[1] * 1000);
    printf("stopping\n");
    ovpn_session_stop((ovpn_session *)values[0]);
    return 0;
}
#else
static void *stop_later(void *argument)
{
    void **values = argument;
    sleep((unsigned)(long)values[1]);
    printf("stopping\n");
    ovpn_session_stop(values[0]);
    return NULL;
}
#endif

static char *json_escape(const char *text)
{
    size_t length = strlen(text);
    char *result = malloc(length * 6 + 1);
    char *out = result;
    for (const unsigned char *in = (const unsigned char *)text; *in; ++in)
    {
        if (*in == '"' || *in == '\\')
        {
            *out++ = '\\';
            *out++ = (char)*in;
        }
        else if (*in < 0x20)
            out += sprintf(out, "\\u%04x", *in);
        else
            *out++ = (char)*in;
    }
    *out = '\0';
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 4)
    {
        fprintf(stderr, "usage: %s <profile.ovpn> <username> <password> [stop-after-seconds]\n", argv[0]);
        return 2;
    }

    char *merged = ovpn_merge_profile_file(argv[1]);
    // The merged content is a JSON string already; splice it into the config.
    const char *content_key = strstr(merged, "\"content\":");
    if (!content_key)
    {
        fprintf(stderr, "merge failed: %s\n", merged);
        return 1;
    }
    const char *content_start = content_key + strlen("\"content\":");
    const char *content_end = strstr(content_start, ",\"ok\"");
    if (!content_end)
        content_end = strstr(content_start, ",\"references\"");
    if (!content_end)
    {
        fprintf(stderr, "unexpected merge output: %s\n", merged);
        return 1;
    }

    char *username = json_escape(argv[2]);
    char *password = json_escape(argv[3]);
    size_t size = (size_t)(content_end - content_start) + strlen(username) + strlen(password) + 128;
    char *config = malloc(size);
    snprintf(config, size, "{\"content\":%.*s,\"username\":\"%s\",\"password\":\"%s\"}",
             (int)(content_end - content_start), content_start, username, password);

    char *eval = ovpn_eval_profile(config);
    printf("eval  %s\n", eval);
    ovpn_string_free(eval);

    char *error = NULL;
    ovpn_callbacks callbacks = {NULL, on_event, on_log};
    ovpn_session *session = ovpn_session_create(config, callbacks, &error);
    if (!session)
    {
        printf("create failed %s\n", error);
        ovpn_string_free(error);
        return 1;
    }

#ifdef _WIN32
    HANDLE stopper = NULL;
    void *stop_arguments[2] = {session, (void *)(intptr_t)(argc > 4 ? atoi(argv[4]) : 0)};
    if (argc > 4)
        stopper = CreateThread(NULL, 0, stop_later, stop_arguments, 0, NULL);
#else
    pthread_t stopper;
    void *stop_arguments[2] = {session, (void *)(long)(argc > 4 ? atoi(argv[4]) : 0)};
    if (argc > 4)
        pthread_create(&stopper, NULL, stop_later, stop_arguments);
#endif

    char *result = ovpn_session_run(session);
    printf("run   %s\n", result);
    ovpn_string_free(result);

    char *stats = ovpn_session_stats(session);
    printf("stats %s\n", stats);
    ovpn_string_free(stats);

#ifdef _WIN32
    if (stopper)
    {
        WaitForSingleObject(stopper, INFINITE);
        CloseHandle(stopper);
    }
#else
    if (argc > 4)
        pthread_join(stopper, NULL);
#endif
    ovpn_session_destroy(session);
    ovpn_string_free(merged);
    free(config);
    free(username);
    free(password);
    return 0;
}
