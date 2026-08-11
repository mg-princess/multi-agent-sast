#include <stdio.h>
#include <stdlib.h>

void uncontrolled_format_string(const char *user_input)
{
    printf(user_input);
}

void shell_command_injection(const char *user_input)
{
    char command[128];
    snprintf(command, sizeof(command), "echo %s", user_input);
    system(command);
}
