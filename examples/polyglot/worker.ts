async function process(ids: number[]) {
    for (const id of ids) {
        await load(id);
    }
}
