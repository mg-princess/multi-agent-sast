#include <stdlib.h>
#include <string.h>

void definite_out_of_bounds(void)
{
    char buffer[8];
    buffer[8] = '\0';
}

void possible_null_dereference(int allocate)
{
    int *value = NULL;
    if (allocate) {
        value = malloc(sizeof(*value));
    }
    *value = 7;
    free(value);
}

void definite_double_free(void)
{
    int *value = malloc(sizeof(*value));
    if (value == NULL) {
        return;
    }
    free(value);
    free(value);
}

void unchecked_copy(const char *input)
{
    char buffer[16];
    strcpy(buffer, input);
}
