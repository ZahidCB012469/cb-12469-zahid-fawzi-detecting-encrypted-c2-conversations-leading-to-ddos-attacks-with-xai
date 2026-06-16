#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "random.h"

#include "sys/log.h"
#define LOG_MODULE "Beacon"
#define LOG_LEVEL LOG_LEVEL_INFO

#define BEACON_SRC_PORT 9765
#define ROOT_DST_PORT   5678

#define BEACON_INTERVAL (2 * CLOCK_SECOND)
#define BEACON_JITTER   (1 * CLOCK_SECOND)

#define SHORT_GAP_MIN_SEC 0
#define SHORT_GAP_MAX_SEC 2
#define BURST_PROB_PERCENT 60

static struct simple_udp_connection udp_conn;

PROCESS(beacon_mote_process, "C2-like beacon sender");
AUTOSTART_PROCESSES(&beacon_mote_process);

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

PROCESS_THREAD(beacon_mote_process, ev, data)
{
  static struct etimer timer;
  static uint32_t tx_count;
  static char payload[32];
  uip_ipaddr_t root_ipaddr;

  PROCESS_BEGIN();

  simple_udp_register(&udp_conn, BEACON_SRC_PORT, NULL, ROOT_DST_PORT, udp_rx_callback);

  etimer_set(&timer, 6 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    if(NETSTACK_ROUTING.node_is_reachable() &&
       NETSTACK_ROUTING.get_root_ipaddr(&root_ipaddr)) {
      uip_ip6addr(&root_ipaddr, 0xfd00, 0, 0, 0, 0, 0, 0, 1);
      snprintf(payload, sizeof(payload), "c2-beacon-%lu", (unsigned long)tx_count);
      simple_udp_sendto(&udp_conn, payload, strlen(payload), &root_ipaddr);
      LOG_INFO("Sent beacon packet #%lu to ", (unsigned long)tx_count);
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
      etimer_set(&timer, BEACON_INTERVAL - (BEACON_JITTER / 2) + (random_rand() % BEACON_JITTER));
    }
  }

  PROCESS_END();
}
