<?php

declare(strict_types=1);

namespace MyTraceLight\Serializer\EnvelopItems;

use MyTraceLight\Attachment\Attachment;
use MyTraceLight\Util\JSON;

class AttachmentItem
{
    public static function toAttachmentItem(Attachment $attachment): ?string
    {
        $data = $attachment->getData();
        if ($data === null) {
            return null;
        }

        $header = [
            'type' => 'attachment',
            'filename' => $attachment->getFilename(),
            'content_type' => $attachment->getContentType(),
            'attachment_type' => 'event.attachment',
            'length' => \strlen($data),
        ];

        return \sprintf("%s\n%s", JSON::encode($header), $data);
    }
}
