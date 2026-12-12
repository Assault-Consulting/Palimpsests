idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    REQUIRES esp_partition esp_timer esp_app_format esp_driver_uart)
