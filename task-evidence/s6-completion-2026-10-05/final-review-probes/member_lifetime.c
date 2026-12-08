#include <stdlib.h>
struct Box{int x;};
void member_lifetime(void){struct Box*p=malloc(sizeof(struct Box));free(p);(*p).x=1;}
