<?php

declare(strict_types=1);

namespace MyTraceLight\Serializer;

/**
 * This interface can be used to customize how an object is serialized in the
 * payload of an event.
 */
interface SerializableInterface
{
    /**
     * Returns an array representation of the object for MyTraceLight.
     *
     * @return mixed[]|null
     */
    public function toMyTraceLight(): ?array;
}
