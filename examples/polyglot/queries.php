<?php
function orders($db, $ids) {
    foreach ($ids as $id) {
        $db->execute($id);
    }
}
