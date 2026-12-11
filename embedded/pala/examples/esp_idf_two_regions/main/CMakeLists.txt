idf_component_register(
    SRCS "main.c" "../../two_regions/pala_two_regions.c"
    INCLUDE_DIRS "." "../../two_regions"
    REQUIRES esp_partition esp_timer)
