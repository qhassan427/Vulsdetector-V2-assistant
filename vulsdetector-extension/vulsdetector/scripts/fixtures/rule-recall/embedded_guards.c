void HAL_Delay(unsigned int ticks);
unsigned int HAL_ADC_GetValue(void *adc);

void bounded_delay(unsigned int ticks) {
    if (ticks <= 10) {
        HAL_Delay(ticks * 2);
    }
}

void bounded_adc(void) {
    unsigned int slots[4] = {0};
    unsigned int index = HAL_ADC_GetValue(0);
    if (index < 4) {
        slots[index] = 1;
    }
}

void ordinary_bounded_loop(void) {
    unsigned int remaining = 3;
    while (remaining > 0) {
        --remaining;
    }
}
