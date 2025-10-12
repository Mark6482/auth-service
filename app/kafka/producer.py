import json
import logging
import uuid
from datetime import datetime
from aiokafka import AIOKafkaProducer

logger = logging.getLogger(__name__)

class KafkaEventProducer:
    def __init__(self, bootstrap_servers: str = "localhost:9092"):
        self.bootstrap_servers = bootstrap_servers
        self.producer = None

    async def start(self):
        self.producer = AIOKafkaProducer(
            bootstrap_servers=self.bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode('utf-8')
        )
        await self.producer.start()

    async def stop(self):
        if self.producer:
            await self.producer.stop()

    async def send_user_event(self, event_type: str, user_data: dict):
        try:
            event = {
                "event_type": event_type,
                "event_id": str(uuid.uuid4()),
                "timestamp": datetime.utcnow().isoformat(),
                "source_service": "auth-service",
                "data": user_data
            }
            
            await self.producer.send_and_wait('user.events', event)
            logger.info(f"Sent {event_type} event for user {user_data.get('user_id')}")
            
        except Exception as e:
            logger.error(f"Failed to send Kafka event: {e}")

# Глобальный экземпляр продюсера
event_producer = KafkaEventProducer()