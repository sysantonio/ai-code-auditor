class Worker {
    void run(java.sql.Statement stmt, int[] ids) throws Exception {
        for (int id : ids) {
            stmt.executeQuery("SELECT 1");
        }
    }
}
