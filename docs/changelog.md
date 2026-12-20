v0.3:
Third milestone (M3): optional Geiger counter board. Pulses on A7 are timestamped by TIM17 input capture at 64 MHz, so the Geiger works together with Sub-GHz. The board is found automatically: 5 V is turned on, the app listens for up to 30 s, and with no pulses it shows "no board" and turns 5 V back off. A quiet board is marked lost and picked up again on the next pulse. Hold OK on the Geiger row to search again. New settings: Geiger (Auto / On / Off) and Clicks. Geiger intervals are mixed in without credit until a raw dump from a real board is assessed. The source grid now shows seven sources.

v0.2:
Second milestone (M2): the built-in radio and sensors join the pool, mixed in without credit. Sub-GHz noise (CC1101 demodulator edges on TIM2, and RSSI), ADC noise on the internal reference, IR receiver timings in manual mode. TIM2 is handed over between Sub-GHz and IR safely. New settings: radio band (Off / 315 / 433.92 / 868.35 MHz) and IR mode, changeable while running. Raw dump: 1,000,000 samples of any source to the SD card for NIST ea_non_iid. Screen shows all six sources.

v0.1:
First milestone (M1): works on a bare Flipper. Sources: STM32 hardware RNG (credited) and CPU cycle jitter (mixed, uncredited). SP 800-90B health tests with startup test, retry and disable. SHA-256 entropy pool with full-entropy 256-bit blocks, TRNG and HMAC_DRBG modes. Output to USB (second virtual COM port, the CLI keeps working) or to a file on the SD card. Known-answer self-tests at start.
