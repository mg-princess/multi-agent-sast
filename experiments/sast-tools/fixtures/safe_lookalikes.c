#include <stdio.h>

void bounded_output(const char *user_input)
{
    char output[128];
    snprintf(output, sizeof(output), "echo %s", user_input);
    printf("%s", output);
}

int guarded_pointer(int *value)
{
    if (value == NULL) {
        return -1;
    }
    return *value;
}
