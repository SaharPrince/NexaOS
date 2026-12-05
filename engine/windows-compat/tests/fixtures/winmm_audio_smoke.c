#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>

#define WINMM_SUCCESS "NEXAOS_WINMM_AUDIO_ENUM_OK"

int main(void) {
    const UINT output_count = waveOutGetNumDevs();
    const UINT input_count = waveInGetNumDevs();
    TIMECAPS timer_caps;
    ZeroMemory(&timer_caps, sizeof(timer_caps));

    MMRESULT result = timeGetDevCaps(&timer_caps, (UINT)sizeof(timer_caps));
    if (result != TIMERR_NOERROR) {
        fprintf(stderr, "timeGetDevCaps failed (MMRESULT %u)\n", (unsigned int)result);
        return 1;
    }
    if (timer_caps.wPeriodMin == 0 || timer_caps.wPeriodMax < timer_caps.wPeriodMin) {
        fprintf(stderr, "Multimedia timer returned invalid period capabilities\n");
        return 1;
    }

    if (output_count > 0) {
        WAVEOUTCAPSW caps;
        ZeroMemory(&caps, sizeof(caps));
        result = waveOutGetDevCapsW(0, &caps, (UINT)sizeof(caps));
        if (result != MMSYSERR_NOERROR || caps.wChannels == 0) {
            fprintf(stderr, "waveOutGetDevCapsW failed or returned invalid channel data (%u)\n",
                    (unsigned int)result);
            return 1;
        }
    }
    if (input_count > 0) {
        WAVEINCAPSW caps;
        ZeroMemory(&caps, sizeof(caps));
        result = waveInGetDevCapsW(0, &caps, (UINT)sizeof(caps));
        if (result != MMSYSERR_NOERROR || caps.wChannels == 0) {
            fprintf(stderr, "waveInGetDevCapsW failed or returned invalid channel data (%u)\n",
                    (unsigned int)result);
            return 1;
        }
    }

    /* Zero devices is a valid headless result, not an audio-playback pass. */
    printf("%s (outputs=%u inputs=%u timer_min_ms=%u timer_max_ms=%u tick=%lu)\n",
           WINMM_SUCCESS, output_count, input_count, timer_caps.wPeriodMin,
           timer_caps.wPeriodMax, (unsigned long)timeGetTime());
    fflush(stdout);
    return 0;
}
