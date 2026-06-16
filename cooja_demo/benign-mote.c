#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "random.h"
#include <stdio.h>
#include <string.h>

#include "sys/log.h"
#define LOG_MODULE "Benign"
#define LOG_LEVEL LOG_LEVEL_INFO

#define BENIGN_SRC_PORT 8765
#define ROOT_DST_PORT   5678

#define MIN_INTERVAL_SEC 20
#define MAX_INTERVAL_SEC 60
#define SHORT_GAP_MIN_SEC 2
#define SHORT_GAP_MAX_SEC 8
#define BURST_PROB_PERCENT 0

static struct simple_udp_connection udp_conn;

PROCESS(benign_mote_process, "Benign periodic sender");
AUTOSTART_PROCESSES(&benign_mote_process);

static void
udp_rx_callback(struct simple_udp_connection *c,
                const uip_ipaddr_t *sender_addr,
                uint16_t sender_port,
                const uip_ipaddr_t *receiver_addr,
                uint16_t receiver_port,
                const uint8_t *data,
                uint16_t datalen)
{
  LOG_INFO("Reply '%.*s' from ", datalen, (const char *)data);
  LOG_INFO_6ADDR(sender_addr);
  LOG_INFO_("\n");
}

PROCESS_THREAD(benign_mote_process, ev, data)
{
  static struct etimer timer;
  static uint32_t tx_count;
  static char payload[96];
  uip_ipaddr_t root_ipaddr;

  PROCESS_BEGIN();

  simple_udp_register(&udp_conn, BENIGN_SRC_PORT, NULL, ROOT_DST_PORT, udp_rx_callback);

  etimer_set(&timer, 5 * CLOCK_SECOND + (random_rand() % (5 * CLOCK_SECOND)));

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    if(NETSTACK_ROUTING.node_is_reachable() &&
       NETSTACK_ROUTING.get_root_ipaddr(&root_ipaddr)) {
      uint16_t app_value = random_rand() % 1000;
      uint16_t sensor_value = random_rand() % 5000;
      uint16_t variant = random_rand() % 4;

      uip_ip6addr(&root_ipaddr, 0xfd00, 0, 0, 0, 0, 0, 0, 1);

      if(variant == 0) {
        snprintf(payload, sizeof(payload), "benign status id=%lu app=%u", (unsigned long)tx_count, app_value);
      } else if(variant == 1) {
        snprintf(payload, sizeof(payload), "benign telemetry seq=%lu sensor=%u temp=%u", (unsigned long)tx_count, sensor_value, app_value);
      } else if(variant == 2) {
        snprintf(payload, sizeof(payload), "benign update #%lu level=%u state=ok", (unsigned long)tx_count, app_value);
      } else {
        snprintf(payload, sizeof(payload), "benign report count=%lu signal=%u noise=%u", (unsigned long)tx_count, sensor_value, app_value);
      }

      simple_udp_sendto(&udp_conn, payload, strlen(payload), &root_ipaddr);
      LOG_INFO("Sent benign packet #%lu to ", (unsigned long)tx_count);
      LOG_INFO_6ADDR(&root_ipaddr);
      LOG_INFO_("\n");
      tx_count++;
    } else {
      LOG_INFO("Root not reachable yet\n");
    }

    if((random_rand() % 100) < BURST_PROB_PERCENT) {
      uint32_t short_gap = SHORT_GAP_MIN_SEC + (random_rand() % (SHORT_GAP_MAX_SEC - SHORT_GAP_MIN_SEC + 1));
      etimer_set(&timer, short_gap * CLOCK_SECOND);
    } else {
      uint32_t gap_sec = MIN_INTERVAL_SEC + (random_rand() % (MAX_INTERVAL_SEC - MIN_INTERVAL_SEC + 1));
      etimer_set(&timer, gap_sec * CLOCK_SECOND);
    }
  }

  PROCESS_END();
}
