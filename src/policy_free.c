#include "policy_free.h"




void domain_hash_free_table(DomainPolicy** table, size_t bucket_count)
{
    if (!table) 
    {
        return;
    }

    for (size_t i = 0; i < bucket_count; i++)
    {
        DomainPolicy* iter = table[i];
        while (iter)
        {
            DomainPolicy* next = iter->p_next;
            free(iter);
            iter = next;
        }
    }
    free(table);
}

void regex_free_array(RegexPolicy* arr, int count)
{
    if (!arr)
    {
        return;
    }

    for (int i = 0; i < count; i++)
    {
        regfree(&arr[i].compiled);
    }

    free(arr);
}